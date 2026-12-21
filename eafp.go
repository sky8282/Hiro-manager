package main

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	eafpMinuteMs             = 60_000
	eafpBaseTransientMs      = 10_000
	eafpMaxTransientMs       = 120_000
	eafpAuthDegradedMs       = 60_000
	eafpMaxAuthDegradedMs    = 300_000
	eafpDefaultRateLimitMs   = 15_000
	eafpMinRateLimitMs       = 5_000
	eafpMaxRateLimitMs       = 120_000
	eafpRegionalDenyTTLMs    = 15 * 60_000
	eafpPeerBlindSuspendMs   = 60_000
	eafpAffinityTTLMs        = 30 * 60_000
	eafpMaxDenyEntries       = 4096
	eafpMaxAffinityEntries   = 8192
	eafpHardDegradeStreak    = 3
)

type OutcomeKind string

const (
	OutcomeSuccess        OutcomeKind = "success"
	OutcomeClientError    OutcomeKind = "client-error"
	OutcomeNotFound       OutcomeKind = "not-found"
	OutcomeRateLimited    OutcomeKind = "rate-limited"
	OutcomeHardDegraded   OutcomeKind = "hard-degraded"
	OutcomeTransientError OutcomeKind = "transient-error"
)

type ClassifiedOutcome struct {
	Kind                 OutcomeKind
	RetryAfterMs         int64
	Reason               string
	ShouldHoldGlobalSlot bool
}

type sourceHealthRecord struct {
	inFlight            int64
	playbackInFlight    int64
	currentWeight       int
	okCount             int64
	failCount           int64
	consecutiveFailures int64
	hardDegraded        bool
	cooldownUntil       int64
	lastLatencyMs       *int64
	ewmaLatencyMs       int64
	lastError           string
}

type affinityEntry struct {
	sourceID  string
	expiresAt int64
}

type SelectCandidateOptions struct {
	Strategy            RoutingStrategy
	RouteKind           RouteKind
	ResourceKey         string
	AffinityKey         string
	AllowedRegions      map[string]struct{}
	Region              string
	Instance            string
	HasExplicitLanguage bool
	PreferPrimary       bool
	Tried               map[string]bool
	NowMs               int64
}

type CandidatePick struct {
	Source UnifiedSource
	IsPeer bool
}

func IsPlaybackRoute(kind RouteKind) bool {
	return kind == RouteKey || kind == RoutePrefetchKey || kind == RouteM3U8
}

func parseEnvelopeCode(body []byte) (int, bool, string) {
	if len(body) == 0 || body[0] != '{' {
		return 0, false, ""
	}
	var env struct {
		Code *int   `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return 0, false, ""
	}
	if env.Code == nil {
		return 0, false, env.Msg
	}
	return *env.Code, true, env.Msg
}

func parseRetryAfterMs(raw string) int64 {
	s := strings.TrimSpace(raw)
	if s == "" {
		return eafpDefaultRateLimitMs
	}
	if secs, err := strconv.ParseFloat(s, 64); err == nil && secs > 0 {
		ms := int64(secs * 1000)
		if ms < eafpMinRateLimitMs {
			return eafpMinRateLimitMs
		}
		if ms > eafpMaxRateLimitMs {
			return eafpMaxRateLimitMs
		}
		return ms
	}
	if t, err := time.Parse(time.RFC1123, s); err == nil {
		delta := time.Until(t).Milliseconds()
		if delta > 0 {
			if delta < eafpMinRateLimitMs {
				return eafpMinRateLimitMs
			}
			if delta > eafpMaxRateLimitMs {
				return eafpMaxRateLimitMs
			}
			return delta
		}
	}
	return eafpDefaultRateLimitMs
}

func ClassifyRelayOutcome(res RelayResult, kind SourceKind) ClassifiedOutcome {
	code, hasCode, msg := parseEnvelopeCode(res.Body)
	logical := res.Status
	if res.Status == 200 && hasCode && code != 0 {
		logical = code
	}

	if logical == 200 {
		return ClassifiedOutcome{Kind: OutcomeSuccess}
	}
	if logical == 400 {
		if msg == "" {
			msg = "HTTP 400"
		}
		return ClassifiedOutcome{Kind: OutcomeClientError, Reason: msg}
	}
	if logical == 404 {
		if msg == "" {
			msg = "Not found"
		}
		return ClassifiedOutcome{Kind: OutcomeNotFound, Reason: msg}
	}
	if logical == 429 {
		if msg == "" {
			msg = "HTTP 429 Rate Limited"
		}
		retryRaw := ""
		if res.Headers != nil {
			retryRaw = res.Headers["retry-after"]
		}
		return ClassifiedOutcome{
			Kind:         OutcomeRateLimited,
			RetryAfterMs: parseRetryAfterMs(retryRaw),
			Reason:       msg,
		}
	}
	if logical == 401 || logical == 403 || (logical == 503 && kind == SourceKindLocal) {
		if msg == "" {
			msg = "HTTP " + strconv.Itoa(logical)
		}
		return ClassifiedOutcome{Kind: OutcomeHardDegraded, Reason: msg}
	}
	if msg == "" {
		msg = "HTTP " + strconv.Itoa(logical)
	}
	return ClassifiedOutcome{
		Kind:                 OutcomeTransientError,
		Reason:               msg,
		ShouldHoldGlobalSlot: logical == 504,
	}
}

func ExtractResourceKey(kind RouteKind, upstreamPath string) string {
	u, err := url.Parse("https://res.internal" + upstreamPath)
	if err != nil {
		return ""
	}
	adamID := strings.TrimSpace(u.Query().Get("adamId"))
	if adamID == "" || adamID == "0" {
		return ""
	}
	switch kind {
	case RouteKey:
		uri := strings.TrimSpace(u.Query().Get("uri"))
		if uri != "" {
			return adamID + ":" + uri
		}
		return adamID
	case RouteLyrics:
		lang := strings.ToLower(strings.TrimSpace(u.Query().Get("language")))
		script := strings.ToLower(strings.TrimSpace(u.Query().Get("script")))
		syl := strings.ToLower(strings.TrimSpace(u.Query().Get("syllable")))
		return adamID + "|" + lang + "|" + script + "|" + syl
	default:
		return adamID
	}
}

func ExtractAffinityKey(kind RouteKind, upstreamPath string) string {
	u, err := url.Parse("https://res.internal" + upstreamPath)
	if err != nil {
		return ""
	}
	adamID := strings.TrimSpace(u.Query().Get("adamId"))
	if adamID == "" || adamID == "0" {
		return ""
	}
	if kind == RouteLyrics {
		rk := ExtractResourceKey(kind, upstreamPath)
		if rk != "" {
			return "lyrics|" + rk
		}
		return ""
	}
	if kind == RouteM3U8 || kind == RouteKey {
		return adamID
	}
	return ""
}

type EafpPoolTracker struct {
	mu               sync.Mutex
	records          map[string]*sourceHealthRecord
	sourceMinute     map[string][]int64
	resourceDenies   map[string]int64
	resourceAffinity map[string]affinityEntry
	blindSuspends    map[string]int64
	playbackWaiters  map[string]map[chan struct{}]struct{}
}

func NewEafpPoolTracker() *EafpPoolTracker {
	return &EafpPoolTracker{
		records:          make(map[string]*sourceHealthRecord),
		sourceMinute:     make(map[string][]int64),
		resourceDenies:   make(map[string]int64),
		resourceAffinity: make(map[string]affinityEntry),
		blindSuspends:    make(map[string]int64),
		playbackWaiters:  make(map[string]map[chan struct{}]struct{}),
	}
}

func (e *EafpPoolTracker) ensureRecordLocked(sourceID string) *sourceHealthRecord {
	rec, ok := e.records[sourceID]
	if !ok {
		rec = &sourceHealthRecord{}
		e.records[sourceID] = rec
	}
	return rec
}

func (e *EafpPoolTracker) ResetWeights() {
	e.mu.Lock()
	for _, rec := range e.records {
		rec.currentWeight = 0
	}
	e.mu.Unlock()
}

func (e *EafpPoolTracker) pruneSourceMinuteLocked(sourceID string, nowMs int64) []int64 {
	list := e.sourceMinute[sourceID]
	if len(list) == 0 {
		return nil
	}
	cutoff := nowMs - eafpMinuteMs
	i := 0
	for i < len(list) && list[i] <= cutoff {
		i++
	}
	if i > 0 {
		list = list[i:]
		if len(list) == 0 {
			delete(e.sourceMinute, sourceID)
			return nil
		}
		e.sourceMinute[sourceID] = list
	}
	return list
}

func effectivePlaybackCap(src UnifiedSource) int {
	if src.Limits.MaxPlaybackConcurrency != nil && *src.Limits.MaxPlaybackConcurrency > 0 {
		return *src.Limits.MaxPlaybackConcurrency
	}
	if src.Kind == SourceKindLocal {
		return MaxInFlightPerBackend
	}
	if src.Kind == SourceKindRelay {
		if src.Limits.MaxConcurrency != nil && *src.Limits.MaxConcurrency > 0 {
			return *src.Limits.MaxConcurrency
		}
		return 1
	}
	return 0
}

func (e *EafpPoolTracker) sourceThrottleRetrySecLocked(src UnifiedSource, nowMs int64, routeKind RouteKind) int {
	rec := e.records[src.ID]
	var inFlight, playInFlight int64
	if rec != nil {
		inFlight = rec.inFlight
		playInFlight = rec.playbackInFlight
	}
	if src.Limits.MaxConcurrency != nil && *src.Limits.MaxConcurrency > 0 && inFlight >= int64(*src.Limits.MaxConcurrency) {
		return 2
	}
	if IsPlaybackRoute(routeKind) {
		capPlay := effectivePlaybackCap(src)
		if capPlay > 0 && playInFlight >= int64(capPlay) {
			return 2
		}
	}
	if src.Limits.MaxPerMinute != nil && *src.Limits.MaxPerMinute > 0 {
		list := e.pruneSourceMinuteLocked(src.ID, nowMs)
		if len(list) >= *src.Limits.MaxPerMinute {
			waitSec := int((list[0] + eafpMinuteMs - nowMs + 999) / 1000)
			if waitSec < 1 {
				waitSec = 1
			}
			return waitSec
		}
	}
	return 0
}

func (e *EafpPoolTracker) isOnlyPlaybackBusyLocked(src UnifiedSource, nowMs int64, routeKind RouteKind) bool {
	if !IsPlaybackRoute(routeKind) {
		return false
	}
	rec := e.records[src.ID]
	if rec == nil {
		return false
	}
	if src.Limits.MaxConcurrency != nil && *src.Limits.MaxConcurrency > 0 && rec.inFlight >= int64(*src.Limits.MaxConcurrency) {
		return false
	}
	if src.Limits.MaxPerMinute != nil && *src.Limits.MaxPerMinute > 0 {
		if len(e.pruneSourceMinuteLocked(src.ID, nowMs)) >= *src.Limits.MaxPerMinute {
			return false
		}
	}
	capPlay := effectivePlaybackCap(src)
	return capPlay > 0 && rec.playbackInFlight >= int64(capPlay)
}

func (e *EafpPoolTracker) PlaybackBusySourceIDs(sources []UnifiedSource, tried map[string]bool, nowMs int64, routeKind RouteKind, instance string, allowedRegions map[string]struct{}) []string {
	if !IsPlaybackRoute(routeKind) {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, s := range sources {
		if !s.Enabled || tried[s.ID] {
			continue
		}
		if instance != "" && s.ID != instance {
			continue
		}
		if len(allowedRegions) > 0 && instance == "" {
			if !(s.Kind == SourceKindRelay && len(s.Regions) == 0) && !sourceMatchesRegions(s, allowedRegions) {
				continue
			}
		}
		if e.isOnlyPlaybackBusyLocked(s, nowMs, routeKind) {
			out = append(out, s.ID)
		}
	}
	return out
}

func (e *EafpPoolTracker) WaitForPlaybackSlot(ctx context.Context, sourceIDs []string, timeout time.Duration) bool {
	if len(sourceIDs) == 0 || timeout <= 0 {
		return false
	}
	ch := make(chan struct{}, 1)
	e.mu.Lock()
	for _, id := range sourceIDs {
		set := e.playbackWaiters[id]
		if set == nil {
			set = make(map[chan struct{}]struct{})
			e.playbackWaiters[id] = set
		}
		set[ch] = struct{}{}
	}
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		for _, id := range sourceIDs {
			if set := e.playbackWaiters[id]; set != nil {
				delete(set, ch)
				if len(set) == 0 {
					delete(e.playbackWaiters, id)
				}
			}
		}
		e.mu.Unlock()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func (e *EafpPoolTracker) GetHealthView(sourceID string, nowMs int64) SourceHealthView {
	e.mu.Lock()
	defer e.mu.Unlock()
	rpmUsed := len(e.pruneSourceMinuteLocked(sourceID, nowMs))
	rec := e.records[sourceID]
	if rec == nil {
		return SourceHealthView{
			Status:  HealthHealthy,
			RPMUsed: rpmUsed,
		}
	}
	var remMs int64
	if rec.cooldownUntil > nowMs {
		remMs = rec.cooldownUntil - nowMs
	}
	status := HealthHealthy
	lastErr := ""
	if remMs > 0 {
		if rec.hardDegraded {
			status = HealthDegraded
		} else {
			status = HealthCooldown
		}
		lastErr = rec.lastError
	}
	var latCopy *int64
	if rec.lastLatencyMs != nil {
		v := *rec.lastLatencyMs
		latCopy = &v
	}
	return SourceHealthView{
		Status:              status,
		InFlight:            rec.inFlight,
		RPMUsed:             rpmUsed,
		OKCount:             rec.okCount,
		FailCount:           rec.failCount,
		ConsecutiveFailures: rec.consecutiveFailures,
		CooldownRemainingMs: remMs,
		LastLatencyMs:       latCopy,
		LastError:           lastErr,
	}
}

func (e *EafpPoolTracker) IsDegraded(sourceID string, nowMs int64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	rec := e.records[sourceID]
	return rec != nil && rec.cooldownUntil > nowMs && rec.hardDegraded
}

func (e *EafpPoolTracker) BeginAttempt(sourceID string, nowMs int64, routeKind RouteKind) {
	e.mu.Lock()
	rec := e.ensureRecordLocked(sourceID)
	rec.inFlight++
	if IsPlaybackRoute(routeKind) {
		rec.playbackInFlight++
	}
	list := e.pruneSourceMinuteLocked(sourceID, nowMs)
	list = append(list, nowMs)
	e.sourceMinute[sourceID] = list
	e.mu.Unlock()
}

func (e *EafpPoolTracker) EndAttempt(sourceID string, routeKind RouteKind) {
	e.mu.Lock()
	rec := e.records[sourceID]
	if rec != nil {
		if rec.inFlight > 0 {
			rec.inFlight--
		}
		if IsPlaybackRoute(routeKind) && rec.playbackInFlight > 0 {
			rec.playbackInFlight--
			if set := e.playbackWaiters[sourceID]; len(set) > 0 {
				for ch := range set {
					select {
					case ch <- struct{}{}:
					default:
					}
					break
				}
			}
		}
	}
	e.mu.Unlock()
}

func (e *EafpPoolTracker) RecordOutcome(
	src UnifiedSource,
	outcome ClassifiedOutcome,
	routeKind RouteKind,
	resourceKey string,
	affinityKey string,
	targetRegion string,
	isPeer bool,
	latencyMs int64,
	nowMs int64,
) {
	if latencyMs < 0 {
		latencyMs = 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if outcome.Kind == OutcomeSuccess {
		rec := e.ensureRecordLocked(src.ID)
		rec.okCount++
		rec.consecutiveFailures = 0
		rec.hardDegraded = false
		rec.cooldownUntil = 0
		rec.lastError = ""
		lat := latencyMs
		rec.lastLatencyMs = &lat
		if rec.ewmaLatencyMs == 0 {
			rec.ewmaLatencyMs = lat
		} else {
			rec.ewmaLatencyMs = (rec.ewmaLatencyMs*7 + lat*3) / 10
		}
		if resourceKey != "" {
			delete(e.resourceDenies, denyKey(src.ID, routeKind, resourceKey))
		}
		if affinityKey != "" {
			e.setAffinityLocked(affinityKey, src.ID, nowMs+eafpAffinityTTLMs)
		}
		if isPeer && targetRegion != "" {
			for _, pr := range src.Regions {
				delete(e.blindSuspends, suspendKey(targetRegion, pr, routeKind))
			}
		}
		return
	}

	if outcome.Kind == OutcomeClientError {
		return
	}

	if affinityKey != "" {
		if cur, ok := e.resourceAffinity[affinityKey]; ok && cur.sourceID == src.ID {
			delete(e.resourceAffinity, affinityKey)
		}
	}

	if outcome.Kind == OutcomeNotFound {
		if resourceKey != "" {
			e.setBoundedLocked(e.resourceDenies, denyKey(src.ID, routeKind, resourceKey), nowMs+eafpRegionalDenyTTLMs)
		}
		if isPeer && targetRegion != "" {
			peerRegions := src.Regions
			if len(peerRegions) == 0 {
				peerRegions = []string{"*"}
			}
			for _, pr := range peerRegions {
				e.setBoundedLocked(e.blindSuspends, suspendKey(targetRegion, pr, routeKind), nowMs+eafpPeerBlindSuspendMs)
			}
		}
		return
	}

	rec := e.ensureRecordLocked(src.ID)
	rec.failCount++
	rec.consecutiveFailures++
	rec.lastError = outcome.Reason
	lat := latencyMs
	rec.lastLatencyMs = &lat

	if outcome.Kind == OutcomeRateLimited {
		rec.hardDegraded = rec.consecutiveFailures >= eafpHardDegradeStreak
		cd := outcome.RetryAfterMs
		if cd <= 0 {
			cd = eafpDefaultRateLimitMs
		}
		if until := nowMs + cd; until > rec.cooldownUntil {
			rec.cooldownUntil = until
		}
		return
	}

	if outcome.Kind == OutcomeHardDegraded {
		rec.hardDegraded = true
		shift := rec.consecutiveFailures - 1
		if shift < 0 {
			shift = 0
		}
		if shift > 3 {
			shift = 3
		}
		backoff := int64(eafpAuthDegradedMs) << uint(shift)
		if backoff > eafpMaxAuthDegradedMs {
			backoff = eafpMaxAuthDegradedMs
		}
		if until := nowMs + backoff; until > rec.cooldownUntil {
			rec.cooldownUntil = until
		}
		return
	}

	rec.hardDegraded = rec.consecutiveFailures >= eafpHardDegradeStreak
	shift := rec.consecutiveFailures - 1
	if shift < 0 {
		shift = 0
	}
	if shift > 4 {
		shift = 4
	}
	backoff := int64(eafpBaseTransientMs) << uint(shift)
	if backoff > eafpMaxTransientMs {
		backoff = eafpMaxTransientMs
	}
	if until := nowMs + backoff; until > rec.cooldownUntil {
		rec.cooldownUntil = until
	}
}

func (e *EafpPoolTracker) ResetSource(sourceID string, regions []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if sourceID == "" {
		for _, rec := range e.records {
			rec.currentWeight = 0
			rec.consecutiveFailures = 0
			rec.hardDegraded = false
			rec.cooldownUntil = 0
			rec.lastError = ""
		}
		e.resourceDenies = make(map[string]int64)
		e.resourceAffinity = make(map[string]affinityEntry)
		e.blindSuspends = make(map[string]int64)
		return
	}
	if rec := e.records[sourceID]; rec != nil {
		rec.currentWeight = 0
		rec.consecutiveFailures = 0
		rec.hardDegraded = false
		rec.cooldownUntil = 0
		rec.lastError = ""
	}
	prefix := sourceID + "|"
	for k := range e.resourceDenies {
		if strings.HasPrefix(k, prefix) {
			delete(e.resourceDenies, k)
		}
	}
	for k, ent := range e.resourceAffinity {
		if ent.sourceID == sourceID {
			delete(e.resourceAffinity, k)
		}
	}
	if len(regions) > 0 {
		rSet := make(map[string]struct{}, len(regions))
		for _, r := range regions {
			rSet[strings.ToLower(strings.TrimSpace(r))] = struct{}{}
		}
		for k := range e.blindSuspends {
			parts := strings.Split(k, "|")
			if len(parts) >= 2 {
				if _, ok := rSet[parts[1]]; ok {
					delete(e.blindSuspends, k)
				}
			}
		}
	}
}

func (e *EafpPoolTracker) RemoveSource(sourceID string, regions []string) {
	if sourceID == "" {
		return
	}
	e.ResetSource(sourceID, regions)
	e.mu.Lock()
	delete(e.records, sourceID)
	delete(e.sourceMinute, sourceID)
	e.mu.Unlock()
}

func (e *EafpPoolTracker) Prune(nowMs int64, activeIDs map[string]struct{}) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, exp := range e.resourceDenies {
		if exp <= nowMs {
			delete(e.resourceDenies, k)
		}
	}
	for k, ent := range e.resourceAffinity {
		if ent.expiresAt <= nowMs {
			delete(e.resourceAffinity, k)
			continue
		}
		if activeIDs != nil {
			if _, ok := activeIDs[ent.sourceID]; !ok {
				delete(e.resourceAffinity, k)
			}
		}
	}
	for k, exp := range e.blindSuspends {
		if exp <= nowMs {
			delete(e.blindSuspends, k)
		}
	}
	for id := range e.sourceMinute {
		e.pruneSourceMinuteLocked(id, nowMs)
	}
	if activeIDs != nil {
		for id := range e.records {
			if _, ok := activeIDs[id]; !ok {
				delete(e.records, id)
			}
		}
		for id := range e.sourceMinute {
			if _, ok := activeIDs[id]; !ok {
				delete(e.sourceMinute, id)
			}
		}
	}
}

func (e *EafpPoolTracker) MinThrottleRetryAfter(sources []UnifiedSource, tried map[string]bool, nowMs int64, instance string, routeKind RouteKind) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	minRetry := 0
	for _, s := range sources {
		if !s.Enabled || tried[s.ID] {
			continue
		}
		if instance != "" && s.ID != instance {
			continue
		}
		r := e.sourceThrottleRetrySecLocked(s, nowMs, routeKind)
		if r > 0 && (minRetry == 0 || r < minRetry) {
			minRetry = r
		}
	}
	return minRetry
}

func (e *EafpPoolTracker) PickNextCandidate(sources []UnifiedSource, opts SelectCandidateOptions) *CandidatePick {
	e.mu.Lock()
	defer e.mu.Unlock()

	enabled := make([]UnifiedSource, 0, len(sources))
	for _, s := range sources {
		if !s.Enabled || opts.Tried[s.ID] {
			continue
		}
		if e.sourceThrottleRetrySecLocked(s, opts.NowMs, opts.RouteKind) != 0 {
			continue
		}
		if len(opts.AllowedRegions) > 0 && opts.Instance == "" {
			isWildcard := s.Kind == SourceKindRelay && len(s.Regions) == 0
			if !isWildcard && !sourceMatchesRegions(s, opts.AllowedRegions) {
				continue
			}
		}
		enabled = append(enabled, s)
	}
	if len(enabled) == 0 {
		return nil
	}

	if opts.Instance != "" {
		for _, s := range enabled {
			if s.ID == opts.Instance {
				return &CandidatePick{Source: s, IsPeer: false}
			}
		}
		return nil
	}

	ordered := make([]UnifiedSource, 0, len(enabled))
	for _, s := range enabled {
		if s.IsDefault {
			ordered = append(ordered, s)
		}
	}
	for _, s := range enabled {
		if !s.IsDefault {
			ordered = append(ordered, s)
		}
	}

	isResourceDenied := func(s UnifiedSource) bool {
		if opts.ResourceKey == "" {
			return false
		}
		k := denyKey(s.ID, opts.RouteKind, opts.ResourceKey)
		exp, ok := e.resourceDenies[k]
		if !ok {
			return false
		}
		if exp <= opts.NowMs {
			delete(e.resourceDenies, k)
			return false
		}
		return true
	}

	isPeerBlindSuspended := func(s UnifiedSource, targetRegion string) bool {
		if targetRegion == "" {
			return false
		}
		peerRegs := s.Regions
		if len(peerRegs) == 0 {
			peerRegs = []string{"*"}
		}
		for _, pr := range peerRegs {
			k := suspendKey(targetRegion, pr, opts.RouteKind)
			if exp, ok := e.blindSuspends[k]; ok {
				if exp > opts.NowMs {
					return true
				}
				delete(e.blindSuspends, k)
			}
		}
		return false
	}

	rankPool := func(pool []UnifiedSource, strat RoutingStrategy, allowAffinity bool) *UnifiedSource {
		if allowAffinity && opts.AffinityKey != "" {
			if prefID := e.getAffinityLocked(opts.AffinityKey, opts.NowMs); prefID != "" {
				for i := range pool {
					s := pool[i]
					if s.ID == prefID && !e.isCoolingDownLocked(s.ID, opts.NowMs) && !isResourceDenied(s) {
						return &s
					}
				}
			}
		}
		return e.rankBestLocked(pool, strat, opts.NowMs)
	}

	if opts.Region == "" {
		eligible := filterSources(ordered, func(s UnifiedSource) bool { return !isResourceDenied(s) })
		pool := eligible
		allowAff := true
		if len(pool) == 0 {
			pool = ordered
			allowAff = false
		}
		pool = e.excludeOverlappingRelaysLocked(pool, nil, opts.NowMs)
		if chosen := rankPool(pool, opts.Strategy, allowAff); chosen != nil {
			return &CandidatePick{Source: *chosen, IsPeer: false}
		}
		return nil
	}

	primaryExact := make([]UnifiedSource, 0)
	wildcardRelays := make([]UnifiedSource, 0)
	primaryIDs := make(map[string]struct{})
	for _, s := range ordered {
		if sliceContains(s.Regions, opts.Region) {
			primaryExact = append(primaryExact, s)
			primaryIDs[s.ID] = struct{}{}
		} else if s.Kind == SourceKindRelay && len(s.Regions) == 0 {
			wildcardRelays = append(wildcardRelays, s)
			primaryIDs[s.ID] = struct{}{}
		}
	}
	peers := make([]UnifiedSource, 0)
	for _, s := range ordered {
		if _, ok := primaryIDs[s.ID]; !ok {
			peers = append(peers, s)
		}
	}
	primaryAll := make([]UnifiedSource, 0, len(primaryExact)+len(wildcardRelays))
	primaryAll = append(primaryAll, primaryExact...)
	primaryAll = append(primaryAll, wildcardRelays...)
	isPeerID := func(id string) bool {
		_, ok := primaryIDs[id]
		return !ok
	}

	allowCrossRegionEAFP := opts.Strategy == RoutingRoundRobin &&
		(opts.RouteKind == RouteM3U8 ||
			opts.RouteKind == RouteKey ||
			opts.RouteKind == RoutePrefetchKey ||
			opts.RouteKind == RouteLicense ||
			opts.RouteKind == RouteWebPlayback ||
			(opts.RouteKind == RouteLyrics && opts.HasExplicitLanguage))

	if !allowCrossRegionEAFP {
		for _, bucket := range [][]UnifiedSource{primaryExact, wildcardRelays, peers} {
			if len(bucket) == 0 {
				continue
			}
			fresh := filterSources(bucket, func(s UnifiedSource) bool { return !isResourceDenied(s) })
			pool := fresh
			allowAff := true
			if len(pool) == 0 {
				pool = bucket
				allowAff = false
			}
			pool = e.preferHealthyLocalLocked(pool, opts.NowMs)
			if chosen := rankPool(pool, opts.Strategy, allowAff); chosen != nil {
				return &CandidatePick{Source: *chosen, IsPeer: isPeerID(chosen.ID)}
			}
		}
		return nil
	}

	if opts.PreferPrimary && len(primaryAll) > 0 {
		fresh := filterSources(primaryAll, func(s UnifiedSource) bool { return !isResourceDenied(s) })
		pool := fresh
		allowAff := true
		if len(pool) == 0 {
			pool = primaryAll
			allowAff = false
		}
		pool = e.preferHealthyLocalLocked(pool, opts.NowMs)
		if chosen := rankPool(pool, RoutingRoundRobin, allowAff); chosen != nil {
			return &CandidatePick{Source: *chosen, IsPeer: false}
		}
	}

	eafpEligible := filterSources(ordered, func(s UnifiedSource) bool {
		if isResourceDenied(s) {
			return false
		}
		if isPeerID(s.ID) && isPeerBlindSuspended(s, opts.Region) {
			return false
		}
		return true
	})
	if len(eafpEligible) > 0 {
		primaryFresh := filterSources(primaryAll, func(s UnifiedSource) bool { return !isResourceDenied(s) })
		localPrimaryFirst := e.preferHealthyLocalLocked(primaryFresh, opts.NowMs)
		if len(localPrimaryFirst) > 0 && len(localPrimaryFirst) < len(primaryFresh) {
			if chosen := rankPool(localPrimaryFirst, RoutingRoundRobin, true); chosen != nil {
				return &CandidatePick{Source: *chosen, IsPeer: false}
			}
		}
		eafpFiltered := e.excludeOverlappingRelaysLocked(eafpEligible, func(s UnifiedSource) bool {
			return !isPeerID(s.ID)
		}, opts.NowMs)
		if chosen := rankPool(eafpFiltered, RoutingRoundRobin, true); chosen != nil {
			return &CandidatePick{Source: *chosen, IsPeer: isPeerID(chosen.ID)}
		}
	}

	if len(primaryAll) > 0 {
		if chosen := e.rankBestLocked(e.preferHealthyLocalLocked(primaryAll, opts.NowMs), RoutingRoundRobin, opts.NowMs); chosen != nil {
			return &CandidatePick{Source: *chosen, IsPeer: false}
		}
	}
	if fb := e.rankBestLocked(e.excludeOverlappingRelaysLocked(ordered, nil, opts.NowMs), RoutingRoundRobin, opts.NowMs); fb != nil {
		return &CandidatePick{Source: *fb, IsPeer: isPeerID(fb.ID)}
	}
	return nil
}

func (e *EafpPoolTracker) rankBestLocked(candidates []UnifiedSource, strategy RoutingStrategy, nowMs int64) *UnifiedSource {
	if len(candidates) == 0 {
		return nil
	}
	if len(candidates) == 1 {
		cp := candidates[0]
		return &cp
	}

	type tierItem struct {
		cand     UnifiedSource
		tier     int
		cooldown int64
		load     int64
		weight   int
		ewmaMs   int64
	}

	bestTier := 3
	items := make([]tierItem, 0, len(candidates))
	for _, c := range candidates {
		rec := e.records[c.ID]
		var cd, load, ewma int64
		degraded := false
		if rec != nil {
			if rec.cooldownUntil > nowMs {
				cd = rec.cooldownUntil - nowMs
			}
			degraded = cd > 0 && rec.hardDegraded
			load = rec.inFlight
			ewma = rec.ewmaLatencyMs
		}
		tier := 0
		if degraded {
			tier = 2
		} else if cd > 0 {
			tier = 1
		}
		if tier < bestTier {
			bestTier = tier
		}
		items = append(items, tierItem{
			cand:     c,
			tier:     tier,
			cooldown: cd,
			load:     load,
			weight:   ClampWeight(c.Weight),
			ewmaMs:   ewma,
		})
	}

	inTier := make([]tierItem, 0, len(items))
	for _, it := range items {
		if it.tier == bestTier {
			inTier = append(inTier, it)
		}
	}
	if len(inTier) == 1 {
		cp := inTier[0].cand
		return &cp
	}

	if bestTier > 0 {
		best := inTier[0]
		for _, cur := range inTier[1:] {
			if cur.cooldown < best.cooldown ||
				(cur.cooldown == best.cooldown && cur.load*int64(best.weight) < best.load*int64(cur.weight)) {
				best = cur
			}
		}
		cp := best.cand
		return &cp
	}

	if strategy == RoutingFailover {
		best := inTier[0]
		for _, cur := range inTier[1:] {
			if best.cand.IsDefault {
				break
			}
			if cur.cand.IsDefault || cur.weight > best.weight {
				best = cur
			}
		}
		cp := best.cand
		return &cp
	}

	minLoad := inTier[0]
	for _, cur := range inTier[1:] {
		if cur.load*int64(minLoad.weight) < minLoad.load*int64(cur.weight) {
			minLoad = cur
		}
	}
	minPool := make([]tierItem, 0, len(inTier))
	for _, it := range inTier {
		if it.load*int64(minLoad.weight) == minLoad.load*int64(it.weight) {
			minPool = append(minPool, it)
		}
	}
	if len(minPool) == 1 {
		cp := minPool[0].cand
		return &cp
	}

	totalWeight := 0
	bestIdx := 0
	bestCW := -1 << 30
	for i, it := range minPool {
		rec := e.ensureRecordLocked(it.cand.ID)
		rec.currentWeight += it.weight
		totalWeight += it.weight
		if rec.currentWeight > bestCW || (rec.currentWeight == bestCW && it.ewmaMs > 0 && (minPool[bestIdx].ewmaMs == 0 || it.ewmaMs < minPool[bestIdx].ewmaMs)) {
			bestCW = rec.currentWeight
			bestIdx = i
		}
	}
	e.ensureRecordLocked(minPool[bestIdx].cand.ID).currentWeight -= totalWeight
	cp := minPool[bestIdx].cand
	return &cp
}

func (e *EafpPoolTracker) isCoolingDownLocked(sourceID string, nowMs int64) bool {
	rec := e.records[sourceID]
	return rec != nil && rec.cooldownUntil > nowMs
}

func (e *EafpPoolTracker) preferHealthyLocalLocked(pool []UnifiedSource, nowMs int64) []UnifiedSource {
	var hasRelay bool
	var localReady []UnifiedSource
	for _, s := range pool {
		if s.Kind == SourceKindRelay {
			hasRelay = true
		} else if s.Kind == SourceKindLocal && !e.isCoolingDownLocked(s.ID, nowMs) {
			localReady = append(localReady, s)
		}
	}
	if hasRelay && len(localReady) > 0 {
		return localReady
	}
	return pool
}

func (e *EafpPoolTracker) excludeOverlappingRelaysLocked(pool []UnifiedSource, keep func(UnifiedSource) bool, nowMs int64) []UnifiedSource {
	localRegions := make(map[string]struct{})
	for _, s := range pool {
		if s.Kind != SourceKindLocal || e.isCoolingDownLocked(s.ID, nowMs) {
			continue
		}
		for _, r := range s.Regions {
			localRegions[r] = struct{}{}
		}
	}
	if len(localRegions) == 0 {
		return pool
	}
	filtered := make([]UnifiedSource, 0, len(pool))
	for _, s := range pool {
		if s.Kind == SourceKindRelay && (keep == nil || !keep(s)) && len(s.Regions) > 0 && sourceMatchesRegions(s, localRegions) {
			continue
		}
		filtered = append(filtered, s)
	}
	if len(filtered) == 0 {
		return pool
	}
	return filtered
}

func (e *EafpPoolTracker) getAffinityLocked(key string, nowMs int64) string {
	ent, ok := e.resourceAffinity[key]
	if !ok {
		return ""
	}
	if ent.expiresAt <= nowMs {
		delete(e.resourceAffinity, key)
		return ""
	}
	return ent.sourceID
}

func (e *EafpPoolTracker) setAffinityLocked(key, sourceID string, exp int64) {
	if len(e.resourceAffinity) >= eafpMaxAffinityEntries {
		for k := range e.resourceAffinity {
			delete(e.resourceAffinity, k)
			if len(e.resourceAffinity) < eafpMaxAffinityEntries*3/4 {
				break
			}
		}
	}
	e.resourceAffinity[key] = affinityEntry{sourceID: sourceID, expiresAt: exp}
}

func (e *EafpPoolTracker) setBoundedLocked(m map[string]int64, key string, val int64) {
	if len(m) >= eafpMaxDenyEntries {
		for k := range m {
			delete(m, k)
			if len(m) < eafpMaxDenyEntries*3/4 {
				break
			}
		}
	}
	m[key] = val
}

func denyKey(sourceID string, kind RouteKind, resourceKey string) string {
	return sourceID + "|" + string(kind) + "|" + resourceKey
}

func suspendKey(targetRegion, peerRegion string, kind RouteKind) string {
	return targetRegion + "|" + peerRegion + "|" + string(kind)
}

func sourceMatchesRegions(s UnifiedSource, allowed map[string]struct{}) bool {
	for _, r := range s.Regions {
		if _, ok := allowed[r]; ok {
			return true
		}
	}
	return false
}

func sliceContains(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}

func filterSources(list []UnifiedSource, fn func(UnifiedSource) bool) []UnifiedSource {
	out := make([]UnifiedSource, 0, len(list))
	for _, s := range list {
		if fn(s) {
			out = append(out, s)
		}
	}
	return out
}