package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultPlaybackTimeout  = 10 * time.Second
	defaultOtherTimeout     = 12 * time.Second
	defaultPlaybackSlotWait = 2 * time.Second
	defaultMaxRetryAttempts = 3
	defaultRetryBudget      = 18 * time.Second
	defaultAbandonedHold    = 15 * time.Second
	maxIPWaiters            = 8
	maxGlobalWaiters        = 64
	proxyMinuteMs           = 60_000
	proxyDayMs              = 86_400_000
)

type semaphore struct {
	mu         sync.Mutex
	max        int
	maxWaiters int
	active     int
	queue      []chan struct{}
}

func newSemaphore(max, maxWaiters int) *semaphore {
	if max < 1 {
		max = 1
	}
	return &semaphore{max: max, maxWaiters: maxWaiters}
}

func (s *semaphore) SetMax(next int) {
	if next < 1 {
		next = 1
	}
	s.mu.Lock()
	s.max = next
	for s.active < s.max && len(s.queue) > 0 {
		s.active++
		ch := s.queue[0]
		s.queue = s.queue[1:]
		close(ch)
	}
	s.mu.Unlock()
}

func (s *semaphore) Active() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

func (s *semaphore) Busy() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active > 0 || len(s.queue) > 0
}

func (s *semaphore) Acquire(ctx context.Context) (func(time.Duration), bool) {
	s.mu.Lock()
	if s.active < s.max {
		s.active++
		s.mu.Unlock()
		return s.makeRelease(), true
	}
	if len(s.queue) >= s.maxWaiters {
		s.mu.Unlock()
		return nil, false
	}
	ch := make(chan struct{})
	s.queue = append(s.queue, ch)
	s.mu.Unlock()

	select {
	case <-ch:
		return s.makeRelease(), true
	case <-ctx.Done():
		s.mu.Lock()
		removed := false
		for i, q := range s.queue {
			if q == ch {
				s.queue = append(s.queue[:i], s.queue[i+1:]...)
				removed = true
				break
			}
		}
		s.mu.Unlock()
		if !removed {
			s.makeRelease()(0)
		}
		return nil, false
	}
}

func (s *semaphore) makeRelease() func(time.Duration) {
	var once sync.Once
	return func(hold time.Duration) {
		once.Do(func() {
			done := func() {
				s.mu.Lock()
				if s.active > 0 {
					s.active--
				}
				if s.active < s.max && len(s.queue) > 0 {
					s.active++
					ch := s.queue[0]
					s.queue = s.queue[1:]
					close(ch)
				}
				s.mu.Unlock()
			}
			if hold > 0 {
				time.AfterFunc(hold, done)
			} else {
				done()
			}
		})
	}
}

type ParsedRoute struct {
	Kind            RouteKind
	Method          string
	Body            []byte
	Region          string
	Instance        string
	AdamID          string
	KeyURI          string
	TargetKeyFormat KeyFormat
	ExplicitFormat  bool
	UpstreamPath    string
	CacheKey        string
	QuotaExempt     bool
	AllowL2         bool
}

type BridgeProbeSummary struct {
	OK          bool     `json:"ok"`
	Status      int      `json:"status"`
	ElapsedMs   int64    `json:"elapsedMs"`
	Ready       bool     `json:"ready"`
	Regions     []string `json:"regions"`
	KeyFormats  []string `json:"keyFormats"`
	ClientCount int      `json:"clientCount"`
	Raw         any      `json:"raw"`
}

type GatewayProxy struct {
	manager        *Manager
	store          *Store
	auth           *AuthService
	cache          *TieredCache
	eafp           *EafpPoolTracker
	catalog        *CatalogProbe
	telemetry      *TelemetryService
	localTransport *http.Transport
	relayTransport *http.Transport

	quotaMu     sync.Mutex
	globalSem   *semaphore
	ipSems      map[string]*semaphore
	ipMin       map[string][]int64
	ipDay       map[string][]int64
	globalMin   []int64
	lastSweepMs int64
}

func NewGatewayProxy(
	manager *Manager,
	store *Store,
	auth *AuthService,
	cache *TieredCache,
	eafp *EafpPoolTracker,
	catalog *CatalogProbe,
	telemetry *TelemetryService,
) *GatewayProxy {
	eff := ResolveEffectiveConfig(manager.AppCfg.Server, store.LoadRuntimeConfig())
	localTr := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 60 * time.Second,
		}).DialContext,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		WriteBufferSize:       32 * 1024,
		ReadBufferSize:        32 * 1024,
		ForceAttemptHTTP2:     false,
	}
	relayTr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 60 * time.Second,
		}).DialContext,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &GatewayProxy{
		manager:        manager,
		store:          store,
		auth:           auth,
		cache:          cache,
		eafp:           eafp,
		catalog:        catalog,
		telemetry:      telemetry,
		localTransport: localTr,
		relayTransport: relayTr,
		globalSem:      newSemaphore(eff.Limits.GlobalConcurrency, maxGlobalWaiters),
		ipSems:         make(map[string]*semaphore),
		ipMin:          make(map[string][]int64),
		ipDay:          make(map[string][]int64),
	}
}

func (gp *GatewayProxy) SyncLimits(eff EffectiveConfig) {
	gp.globalSem.SetMax(eff.Limits.GlobalConcurrency)
	gp.quotaMu.Lock()
	for _, sem := range gp.ipSems {
		sem.SetMax(eff.Limits.IPConcurrency)
	}
	gp.quotaMu.Unlock()
}

func (gp *GatewayProxy) MetricsSnapshot() (int, int, int) {
	nowMs := time.Now().UnixMilli()
	gp.quotaMu.Lock()
	gp.globalMin = pruneTimestamps(gp.globalMin, nowMs-proxyMinuteMs)
	globalMissMin := len(gp.globalMin)
	activeClients := len(gp.ipDay)
	gp.quotaMu.Unlock()
	return gp.globalSem.Active(), globalMissMin, activeClients
}

func pruneTimestamps(list []int64, cutoff int64) []int64 {
	i := 0
	for i < len(list) && list[i] <= cutoff {
		i++
	}
	if i == 0 {
		return list
	}
	return list[i:]
}

func (gp *GatewayProxy) sweepQuotaIfNeeded() {
	nowMs := time.Now().UnixMilli()
	gp.quotaMu.Lock()
	if nowMs-gp.lastSweepMs < proxyMinuteMs {
		gp.quotaMu.Unlock()
		return
	}
	gp.lastSweepMs = nowMs
	for k, list := range gp.ipMin {
		list = pruneTimestamps(list, nowMs-proxyMinuteMs)
		if len(list) == 0 {
			delete(gp.ipMin, k)
		} else {
			gp.ipMin[k] = list
		}
	}
	for k, list := range gp.ipDay {
		list = pruneTimestamps(list, nowMs-proxyDayMs)
		if len(list) == 0 {
			delete(gp.ipDay, k)
		} else {
			gp.ipDay[k] = list
		}
	}
	for k, sem := range gp.ipSems {
		if !sem.Busy() {
			delete(gp.ipSems, k)
		}
	}
	gp.globalMin = pruneTimestamps(gp.globalMin, nowMs-proxyMinuteMs)
	gp.quotaMu.Unlock()

	gp.eafp.Prune(nowMs, nil)
}

func (gp *GatewayProxy) checkAndRecordQuota(clientKey string, limits RateLimitsConfig, multiplier int) (int, string) {
	if multiplier < 1 {
		multiplier = 1
	}
	nowMs := time.Now().UnixMilli()
	ipPerMin := limits.IPPerMinute * multiplier
	ipPerDay := limits.IPPerDay * multiplier

	gp.quotaMu.Lock()
	defer gp.quotaMu.Unlock()

	mList := pruneTimestamps(gp.ipMin[clientKey], nowMs-proxyMinuteMs)
	if len(mList) >= ipPerMin {
		wait := int((mList[0] + proxyMinuteMs - nowMs + 999) / 1000)
		if wait < 1 {
			wait = 1
		}
		gp.ipMin[clientKey] = mList
		return wait, "rate limit exceeded for this client"
	}

	dList := pruneTimestamps(gp.ipDay[clientKey], nowMs-proxyDayMs)
	if len(dList) >= ipPerDay {
		wait := int((dList[0] + proxyDayMs - nowMs + 999) / 1000)
		if wait < 1 {
			wait = 1
		}
		gp.ipDay[clientKey] = dList
		return wait, "daily rate limit exceeded for this client"
	}

	gp.globalMin = pruneTimestamps(gp.globalMin, nowMs-proxyMinuteMs)
	if len(gp.globalMin) >= limits.GlobalPerMinute {
		wait := int((gp.globalMin[0] + proxyMinuteMs - nowMs + 999) / 1000)
		if wait < 1 {
			wait = 1
		}
		return wait, "gateway is busy; retry shortly"
	}

	gp.ipMin[clientKey] = append(mList, nowMs)
	gp.ipDay[clientKey] = append(dList, nowMs)
	gp.globalMin = append(gp.globalMin, nowMs)
	return 0, ""
}

func ParseWrapperRoute(path string, query url.Values, forcedRegion string, defaultFmt KeyFormat, out OutputCapabilities) (*ParsedRoute, int, string) {
	cleanPath := strings.TrimRight(path, "/")
	if cleanPath == "" {
		cleanPath = "/"
	}
	region := strings.ToLower(strings.TrimSpace(forcedRegion))
	if region == "" {
		region = strings.ToLower(strings.TrimSpace(query.Get("region")))
	}
	if !regionCodeRe.MatchString(region) {
		region = ""
	}
	instance := strings.TrimSpace(query.Get("instance"))
	if !instanceRe.MatchString(instance) {
		instance = ""
	}

	switch cleanPath {
	case "/status":
		return &ParsedRoute{
			Kind:         RouteStatus,
			UpstreamPath: "/status",
			CacheKey:     "status",
			QuotaExempt:  true,
			AllowL2:      false,
		}, http.StatusOK, ""

	case "/token":
		scope := region
		if instance != "" {
			scope = "inst:" + instance
		}
		return &ParsedRoute{
			Kind:         RouteToken,
			Region:       region,
			Instance:     instance,
			UpstreamPath: "/token",
			CacheKey:     "token|" + scope,
			QuotaExempt:  false,
			AllowL2:      false,
		}, http.StatusOK, ""

	case "/m3u8":
		adamID := strings.TrimSpace(query.Get("adamId"))
		if !adamIDRe.MatchString(adamID) {
			return nil, http.StatusBadRequest, "invalid adamId"
		}
		q := url.Values{}
		q.Set("adamId", adamID)
		scope := ""
		if instance != "" {
			scope = "&instance=" + url.QueryEscape(instance)
		} else if region != "" {
			scope = "&region=" + region
		}
		return &ParsedRoute{
			Kind:         RouteM3U8,
			Region:       region,
			Instance:     instance,
			AdamID:       adamID,
			UpstreamPath: "/m3u8?" + q.Encode(),
			CacheKey:     "m3u8?" + q.Encode() + scope,
			AllowL2:      true,
		}, http.StatusOK, ""

	case "/webplayback":
		adamID := strings.TrimSpace(query.Get("adamId"))
		if !adamIDRe.MatchString(adamID) {
			return nil, http.StatusBadRequest, "invalid adamId"
		}
		q := url.Values{}
		q.Set("adamId", adamID)
		scope := ""
		if instance != "" {
			scope = "&instance=" + url.QueryEscape(instance)
		} else if region != "" {
			scope = "&region=" + region
		}
		return &ParsedRoute{
			Kind:         RouteWebPlayback,
			Region:       region,
			Instance:     instance,
			AdamID:       adamID,
			UpstreamPath: "/webplayback?" + q.Encode(),
			CacheKey:     "webplayback?" + q.Encode() + scope,
			AllowL2:      false,
		}, http.StatusOK, ""

	case "/key":
		adamID := strings.TrimSpace(query.Get("adamId"))
		if adamID == "" {
			adamID = PrefetchAdamID
		}
		if !adamIDRe.MatchString(adamID) {
			return nil, http.StatusBadRequest, "invalid adamId"
		}
		uri := strings.TrimSpace(query.Get("uri"))
		if !strings.HasPrefix(uri, "skd://") || len(uri) > 256 {
			return nil, http.StatusBadRequest, "invalid key uri"
		}
		fmtTarget, status, msg := ResolveTargetKeyFormat(query.Get("format"), out, defaultFmt)
		if status != http.StatusOK {
			return nil, status, msg
		}
		isPrefetch := uri == PrefetchKeyURI
		q := url.Values{}
		q.Set("adamId", adamID)
		q.Set("uri", uri)
		scope := ""
		if instance != "" {
			scope = "&instance=" + url.QueryEscape(instance)
		}
		kind := RouteKey
		if isPrefetch {
			kind = RoutePrefetchKey
		}
		return &ParsedRoute{
			Kind:            kind,
			Region:          region,
			Instance:        instance,
			AdamID:          adamID,
			KeyURI:          uri,
			TargetKeyFormat: fmtTarget,
			ExplicitFormat:  strings.TrimSpace(query.Get("format")) != "",
			UpstreamPath:    "/key?" + q.Encode(),
			CacheKey:        "key?uri=" + url.QueryEscape(uri) + scope,
			QuotaExempt:     isPrefetch,
			AllowL2:         true,
		}, http.StatusOK, ""

	case "/lyrics":
		adamID := strings.TrimSpace(query.Get("adamId"))
		if !adamIDRe.MatchString(adamID) {
			return nil, http.StatusBadRequest, "invalid adamId"
		}
		lang := strings.TrimSpace(query.Get("language"))
		if lang != "" && !langTagRe.MatchString(lang) {
			return nil, http.StatusBadRequest, "invalid language"
		}
		script := strings.TrimSpace(query.Get("script"))
		if script != "" && !langTagRe.MatchString(script) {
			return nil, http.StatusBadRequest, "invalid script"
		}
		sylRaw := strings.ToLower(strings.TrimSpace(query.Get("syllable")))
		if sylRaw != "" && sylRaw != "true" && sylRaw != "false" && sylRaw != "1" && sylRaw != "0" {
			return nil, http.StatusBadRequest, "invalid syllable flag"
		}
		q := url.Values{}
		q.Set("adamId", adamID)
		if lang != "" {
			q.Set("language", lang)
		}
		if script != "" {
			q.Set("script", script)
		}
		if sylRaw == "true" || sylRaw == "1" {
			q.Set("syllable", "1")
		} else if sylRaw == "false" || sylRaw == "0" {
			q.Set("syllable", "0")
		}
		scope := ""
		if instance != "" {
			scope = "&instance=" + url.QueryEscape(instance)
		} else if region != "" {
			scope = "&region=" + region
		}
		return &ParsedRoute{
			Kind:         RouteLyrics,
			Region:       region,
			Instance:     instance,
			AdamID:       adamID,
			UpstreamPath: "/lyrics?" + q.Encode(),
			CacheKey:     "lyrics?" + q.Encode() + scope,
			AllowL2:      true,
		}, http.StatusOK, ""

	default:
		return nil, http.StatusNotFound, "endpoint not available"
	}
}

func extractClientIP(r *http.Request) string {
	if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
		return cf
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		if idx := strings.IndexByte(xff, ','); idx > 0 {
			return strings.TrimSpace(xff[:idx])
		}
		return xff
	}
	return r.RemoteAddr
}

func isLoopbackRequest(r *http.Request) bool {
	ipStr := extractClientIP(r)
	if h, _, err := net.SplitHostPort(ipStr); err == nil {
		ipStr = h
	}
	ip := net.ParseIP(strings.Trim(ipStr, "[]"))
	return ip != nil && ip.IsLoopback()
}

func writeJSONPayload(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeGatewayResult(w http.ResponseWriter, res RelayResult, headOnly bool) {
	ct := res.ContentType
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "no-store")
	for k, v := range res.Headers {
		if v != "" {
			w.Header().Set(k, v)
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(res.Body)))
	w.WriteHeader(res.Status)
	if !headOnly {
		_, _ = w.Write(res.Body)
	}
}

func (gp *GatewayProxy) ServePublic(w http.ResponseWriter, r *http.Request, forcedRegion string, defaultFmt KeyFormat, isRegionalPort bool) {
	eff := ResolveEffectiveConfig(gp.manager.AppCfg.Server, gp.store.LoadRuntimeConfig())
	gp.SyncLimits(eff)
	gp.sweepQuotaIfNeeded()

	isLocal := isRegionalPort || isLoopbackRequest(r)
	compatKey := strings.TrimSpace(r.Header.Get("X-Compat-Key"))
	compatUser, compatValid := gp.auth.CheckCompatKey(compatKey, gp.manager.HasHealthyAccountForOwner)
	corsEff := eff
	if isLocal || compatValid {
		corsEff.EnforceOrigin = false
	}

	okCORS, corsStatus, corsMsg, origin := CheckPublicCORS(r, corsEff)
	WriteCORSHeaders(w, origin)
	if !okCORS {
		writeJSONPayload(w, corsStatus, map[string]any{"code": corsStatus, "msg": corsMsg})
		return
	}

	method := strings.ToUpper(r.Method)
	if method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodPost {
		writeJSONPayload(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "msg": "method not allowed"})
		return
	}

	cleanPath := r.URL.Path
	if !isRegionalPort && strings.HasPrefix(cleanPath, "/region/") {
		trimmed := strings.TrimPrefix(cleanPath, "/region/")
		parts := strings.SplitN(trimmed, "/", 2)
		reg := strings.ToLower(strings.TrimSpace(parts[0]))
		if !regionCodeRe.MatchString(reg) {
			writeJSONPayload(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "invalid region"})
			return
		}
		forcedRegion = reg
		cleanPath = "/"
		if len(parts) == 2 && parts[1] != "" {
			cleanPath = "/" + parts[1]
		}
		if defaultFmt == "" {
			defaultFmt = KeyFormatCBCS
		}
	}

	if cleanPath == "/api/regions" {
		regions, counts := gp.manager.GetRunningRegions()
		writeJSONPayload(w, http.StatusOK, map[string]any{
			"regions": regions,
			"counts":  counts,
		})
		return
	}

	if cleanPath == "/api/compat_status" {
		compatKey := strings.TrimSpace(r.Header.Get("X-Compat-Key"))
		if eff.RequireCompatKey {
			if _, valid := gp.auth.CheckCompatKey(compatKey, gp.manager.HasHealthyAccountForOwner); !valid {
				writeJSONPayload(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "invalid or inactive X-Compat-Key"})
				return
			}
		}
		regions, counts := gp.manager.GetRunningRegions()
		writeJSONPayload(w, http.StatusOK, map[string]any{
			"code":       0,
			"msg":        "SUCCESS",
			"regions":    regions,
			"counts":     counts,
			"keyFormats": eff.Output.KeyFormats,
		})
		return
	}

	var route *ParsedRoute
	var status int
	var msg string

	if method == http.MethodPost {
		if strings.TrimRight(cleanPath, "/") != "/license" {
			writeJSONPayload(w, http.StatusMethodNotAllowed, map[string]any{"code": 405, "msg": "method not allowed"})
			return
		}
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
		_ = r.Body.Close()
		if err != nil || len(rawBody) == 0 {
			writeJSONPayload(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "empty license body"})
			return
		}
		var licReq struct {
			AdamID    string `json:"adamId"`
			Challenge string `json:"challenge"`
			URI       string `json:"uri"`
			DRMType   string `json:"drm-type"`
		}
		if err := json.Unmarshal(rawBody, &licReq); err != nil {
			writeJSONPayload(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "invalid license json"})
			return
		}
		licReq.AdamID = strings.TrimSpace(licReq.AdamID)
		licReq.Challenge = strings.TrimSpace(licReq.Challenge)
		licReq.URI = strings.TrimSpace(licReq.URI)
		licReq.DRMType = strings.ToLower(strings.TrimSpace(licReq.DRMType))
		if !adamIDRe.MatchString(licReq.AdamID) || licReq.Challenge == "" || licReq.URI == "" {
			writeJSONPayload(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "missing adamId, challenge, or uri"})
			return
		}
		if licReq.DRMType != "" && licReq.DRMType != "wv" && licReq.DRMType != "pr" {
			writeJSONPayload(w, http.StatusBadRequest, map[string]any{"code": 400, "msg": "invalid drm-type; use wv or pr"})
			return
		}
		reg := strings.ToLower(strings.TrimSpace(forcedRegion))
		if reg == "" {
			reg = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("region")))
		}
		if !regionCodeRe.MatchString(reg) {
			reg = ""
		}
		inst := strings.TrimSpace(r.URL.Query().Get("instance"))
		if !instanceRe.MatchString(inst) {
			inst = ""
		}
		route = &ParsedRoute{
			Kind:         RouteLicense,
			Method:       http.MethodPost,
			Body:         rawBody,
			Region:       reg,
			Instance:     inst,
			AdamID:       licReq.AdamID,
			KeyURI:       licReq.URI,
			UpstreamPath: "/license",
			AllowL2:      false,
		}
	} else {
		route, status, msg = ParseWrapperRoute(cleanPath, r.URL.Query(), forcedRegion, defaultFmt, eff.Output)
		if status != http.StatusOK {
			writeJSONPayload(w, status, map[string]any{"code": status, "msg": msg})
			return
		}
		route.Method = http.MethodGet
	}

	if route.Kind == RoutePrefetchKey {
		res := BuildPrefetchKeyResult(route.TargetKeyFormat)
		gp.telemetry.RecordEvent(time.Now().UnixMilli(), route.Kind, "l1-hit", 1, false, nil)
		writeGatewayResult(w, res, method == http.MethodHead)
		return
	}

	if route.Kind == RouteToken && !isLocal {
		sess, _, _ := gp.auth.CheckAuth(r)
		if !gp.auth.IsAdmin(sess) && !compatValid {
			writeJSONPayload(w, http.StatusForbidden, map[string]any{"code": 403, "msg": "token endpoint requires local access or valid key"})
			return
		}
	}

	if !isLocal && eff.RequireCompatKey && route.Kind != RouteStatus && !compatValid {
		sess, _, _ := gp.auth.CheckAuth(r)
		if !gp.auth.IsAdmin(sess) {
			writeJSONPayload(w, http.StatusUnauthorized, map[string]any{"code": 401, "msg": "valid X-Compat-Key required"})
			return
		}
	}

	quotaMult := 1
	if compatValid && compatUser != nil {
		quotaMult = 4
	}
	quotaExempt := route.QuotaExempt || isLocal

	if route.Kind == RouteLicense {
		clientKey := NormalizeClientKey(extractClientIP(r))
		releaseGlobal, acquired := gp.globalSem.Acquire(r.Context())
		if !acquired {
			w.Header().Set("Retry-After", "2")
			writeJSONPayload(w, http.StatusTooManyRequests, map[string]any{"code": 429, "msg": "gateway saturated; retry shortly"})
			return
		}
		if !quotaExempt {
			if waitSec, errMsg := gp.checkAndRecordQuota(clientKey, eff.Limits, quotaMult); waitSec > 0 {
				releaseGlobal(0)
				w.Header().Set("Retry-After", strconv.Itoa(waitSec))
				writeJSONPayload(w, http.StatusTooManyRequests, map[string]any{"code": 429, "msg": errMsg})
				return
			}
		}
		sources := gp.manager.ListUnifiedSources(eff)
		res := gp.ExecutePoolRequest(r.Context(), sources, eff, route, releaseGlobal)
		writeGatewayResult(w, res, false)
		return
	}

	scopedKey := ScopedCacheKey(eff.CacheEpoch, route.CacheKey)
	isKeyRoute := route.Kind == RouteKey || route.Kind == RoutePrefetchKey

	if cachedRes, src, ok := gp.cache.Get(scopedKey, route.AllowL2, time.Now().UnixMilli()); ok {
		kindStr := "l1-hit"
		if src == CacheHitL2 {
			kindStr = "l2-hit"
		}
		gp.telemetry.RecordEvent(time.Now().UnixMilli(), route.Kind, kindStr, 1, false, nil)
		if isKeyRoute {
			cachedRes = RenderKeyResult(cachedRes, route.TargetKeyFormat, route.KeyURI, false, !route.ExplicitFormat && eff.Output.X86)
		}
		writeGatewayResult(w, cachedRes, method == http.MethodHead)
		return
	}

	clientKey := NormalizeClientKey(extractClientIP(r))
	var releaseIP func(time.Duration)
	if !quotaExempt {
		gp.quotaMu.Lock()
		ipSem, exists := gp.ipSems[clientKey]
		if !exists {
			ipSem = newSemaphore(eff.Limits.IPConcurrency, maxIPWaiters)
			gp.ipSems[clientKey] = ipSem
		}
		gp.quotaMu.Unlock()

		var acquired bool
		releaseIP, acquired = ipSem.Acquire(r.Context())
		if !acquired {
			w.Header().Set("Retry-After", "2")
			writeJSONPayload(w, http.StatusTooManyRequests, map[string]any{"code": 429, "msg": "too many concurrent requests"})
			return
		}
		defer func() {
			releaseIP(0)
			gp.quotaMu.Lock()
			if sem, ok := gp.ipSems[clientKey]; ok && !sem.Busy() {
				delete(gp.ipSems, clientKey)
			}
			gp.quotaMu.Unlock()
		}()
	}

	res, cacheSrc, err := gp.cache.Do(
		r.Context(),
		scopedKey,
		route.AllowL2,
		false,
		false,
		route.Kind,
		eff.M3U8CacheSec,
		func(flightCtx context.Context) (RelayResult, error) {
			releaseGlobal, acquired := gp.globalSem.Acquire(flightCtx)
			if !acquired {
				return RelayResult{
					Status:      http.StatusTooManyRequests,
					ContentType: "application/json; charset=utf-8",
					Body:        []byte(`{"code":429,"msg":"gateway saturated; retry shortly"}`),
					Headers:     map[string]string{"retry-after": "2", "x-relay-cache": "MISS"},
				}, nil
			}
			if !quotaExempt {
				if waitSec, errMsg := gp.checkAndRecordQuota(clientKey, eff.Limits, quotaMult); waitSec > 0 {
					releaseGlobal(0)
					body, _ := json.Marshal(map[string]any{"code": 429, "msg": errMsg})
					return RelayResult{
						Status:      http.StatusTooManyRequests,
						ContentType: "application/json; charset=utf-8",
						Body:        body,
						Headers:     map[string]string{"retry-after": strconv.Itoa(waitSec), "x-relay-cache": "MISS"},
					}, nil
				}
			}
			sources := gp.manager.ListUnifiedSources(eff)
			return gp.ExecutePoolRequest(flightCtx, sources, eff, route, releaseGlobal), nil
		},
	)
	if err != nil {
		statusCode := http.StatusGatewayTimeout
		if !errors.Is(err, context.DeadlineExceeded) {
			statusCode = 499
		}
		writeJSONPayload(w, statusCode, map[string]any{"code": statusCode, "msg": err.Error()})
		return
	}

	if cacheSrc == CacheHitL1 {
		gp.telemetry.RecordEvent(time.Now().UnixMilli(), route.Kind, "l1-hit", 1, false, nil)
	} else if cacheSrc == CacheHitL2 {
		gp.telemetry.RecordEvent(time.Now().UnixMilli(), route.Kind, "l2-hit", 1, false, nil)
	} else if cacheSrc == CacheHitCoalesced {
		gp.telemetry.RecordEvent(time.Now().UnixMilli(), route.Kind, "coalesced", 1, false, nil)
	}

	if isKeyRoute {
		res = RenderKeyResult(res, route.TargetKeyFormat, route.KeyURI, false, !route.ExplicitFormat && eff.Output.X86)
	}
	writeGatewayResult(w, res, method == http.MethodHead)
}

func (gp *GatewayProxy) ExecutePoolRequest(
	ctx context.Context,
	allSources []UnifiedSource,
	eff EffectiveConfig,
	route *ParsedRoute,
	releaseGlobal func(time.Duration),
) RelayResult {
	var holdDuration time.Duration
	defer func() {
		if releaseGlobal != nil {
			releaseGlobal(holdDuration)
		}
	}()

	reqStart := time.Now()
	if route.Kind == RouteStatus {
		res := gp.executeAggregatedStatus(ctx, allSources, eff)
		lat := time.Since(reqStart).Milliseconds()
		kind := "origin-ok"
		if res.Status != http.StatusOK {
			kind = "origin-err"
		}
		gp.telemetry.RecordEvent(time.Now().UnixMilli(), route.Kind, kind, 1, false, &lat)
		return res
	}

	resourceKey := ExtractResourceKey(route.Kind, route.UpstreamPath)
	affinityKey := ExtractAffinityKey(route.Kind, route.UpstreamPath)
	hasExplicitLang := false
	if route.Kind == RouteLyrics {
		if u, err := url.Parse("https://res.internal" + route.UpstreamPath); err == nil {
			hasExplicitLang = strings.TrimSpace(u.Query().Get("language")) != ""
		}
	}

	candidates := allSources
	if route.Kind == RouteToken && route.Instance == "" {
		localOnly := make([]UnifiedSource, 0, len(allSources))
		for _, s := range allSources {
			if s.Kind != SourceKindLocal {
				continue
			}
			if route.Region != "" && !sliceContains(s.Regions, route.Region) {
				continue
			}
			localOnly = append(localOnly, s)
		}
		candidates = localOnly
	} else if (route.Kind == RouteLicense || route.Kind == RouteWebPlayback) && route.Instance == "" {
		relayOnly := make([]UnifiedSource, 0, len(allSources))
		for _, s := range allSources {
			if s.Kind != SourceKindRelay {
				continue
			}
			relayOnly = append(relayOnly, s)
		}
		candidates = relayOnly
	}

	tried := make(map[string]bool)
	preferPrimary := false
	catalogProbed := false
	var allowedRegions map[string]struct{}
	attempts := 0
	var lastRes *RelayResult
	var lastPrimaryRes *RelayResult
	retryDeadline := reqStart.Add(defaultRetryBudget)
	waitedForSlot := false

	for attempts < defaultMaxRetryAttempts {
		now := time.Now()
		if attempts > 0 && !now.Before(retryDeadline) {
			break
		}
		nowMs := now.UnixMilli()

		pick := gp.eafp.PickNextCandidate(candidates, SelectCandidateOptions{
			Strategy:            eff.RoutingStrategy,
			RouteKind:           route.Kind,
			ResourceKey:         resourceKey,
			AffinityKey:         affinityKey,
			AllowedRegions:      allowedRegions,
			Region:              route.Region,
			Instance:            route.Instance,
			HasExplicitLanguage: hasExplicitLang,
			PreferPrimary:       preferPrimary,
			Tried:               tried,
			NowMs:               nowMs,
		})
		if pick == nil && !waitedForSlot {
			busyIDs := gp.eafp.PlaybackBusySourceIDs(candidates, tried, nowMs, route.Kind, route.Instance, allowedRegions)
			if len(busyIDs) > 0 {
				waitedForSlot = true
				waitDur := defaultPlaybackSlotWait
				if rem := time.Until(retryDeadline); rem < waitDur {
					waitDur = rem
				}
				if waitDur > 0 && gp.eafp.WaitForPlaybackSlot(ctx, busyIDs, waitDur) {
					pick = gp.eafp.PickNextCandidate(candidates, SelectCandidateOptions{
						Strategy:            eff.RoutingStrategy,
						RouteKind:           route.Kind,
						ResourceKey:         resourceKey,
						AffinityKey:         affinityKey,
						AllowedRegions:      allowedRegions,
						Region:              route.Region,
						Instance:            route.Instance,
						HasExplicitLanguage: hasExplicitLang,
						PreferPrimary:       preferPrimary,
						Tried:               tried,
						NowMs:               time.Now().UnixMilli(),
					})
				}
			}
		}
		if pick == nil {
			break
		}

		src := pick.Source
		tried[src.ID] = true
		attempts++

		t0 := time.Now()
		baseTimeout := defaultOtherTimeout
		if IsPlaybackRoute(route.Kind) {
			baseTimeout = defaultPlaybackTimeout
		}
		attemptTimeout := baseTimeout
		if attempts > 1 {
			if rem := time.Until(retryDeadline); rem < attemptTimeout {
				attemptTimeout = rem
			}
			if attemptTimeout < time.Second {
				attemptTimeout = time.Second
			}
		}

		gp.eafp.BeginAttempt(src.ID, t0.UnixMilli(), route.Kind)
		var res RelayResult
		if src.Kind == SourceKindLocal {
			res = gp.callLocalSource(ctx, src, route.UpstreamPath, route.Kind, attemptTimeout)
		} else {
			relayPath := route.UpstreamPath
			if !pick.IsPeer && route.Region != "" && (route.Kind == RouteM3U8 || route.Kind == RouteKey || route.Kind == RouteLyrics || route.Kind == RouteLicense || route.Kind == RouteWebPlayback) {
				relayPath = appendRegionParam(relayPath, route.Region)
			}
			res = gp.callRelaySource(ctx, src, route.Method, relayPath, route.Body, route.Kind, attemptTimeout)
		}
		gp.eafp.EndAttempt(src.ID, route.Kind)

		nowAfter := time.Now()
		latMs := nowAfter.Sub(t0).Milliseconds()
		outcome := ClassifyRelayOutcome(res, src.Kind)
		if outcome.ShouldHoldGlobalSlot {
			holdDuration = defaultAbandonedHold
		}

		gp.eafp.RecordOutcome(src, outcome, route.Kind, resourceKey, affinityKey, route.Region, pick.IsPeer, latMs, nowAfter.UnixMilli())
		gp.telemetry.RecordSourceOutcome(src.ID, outcome.Kind == OutcomeSuccess, attempts > 1, latMs, nowAfter.UnixMilli())

		if res.Headers == nil {
			res.Headers = make(map[string]string)
		}
		res.Headers["x-relay-attempts"] = strconv.Itoa(attempts)
		if attempts > 1 {
			res.Headers["x-relay-failover"] = "1"
		}

		resCopy := res
		lastRes = &resCopy
		if !pick.IsPeer {
			lastPrimaryRes = &resCopy
		}

		if outcome.Kind == OutcomeSuccess || outcome.Kind == OutcomeClientError {
			totalLat := time.Since(reqStart).Milliseconds()
			kindStr := "origin-ok"
			if outcome.Kind != OutcomeSuccess {
				kindStr = "origin-err"
			}
			gp.telemetry.RecordEvent(nowAfter.UnixMilli(), route.Kind, kindStr, 1, attempts > 1, &totalLat)
			return res
		}

		if outcome.Kind == OutcomeNotFound {
			if pick.IsPeer {
				preferPrimary = true
			}
			if !catalogProbed &&
				route.Instance == "" &&
				!(pick.IsPeer && route.Region != "") &&
				(route.Kind == RouteM3U8 || route.Kind == RouteLyrics) &&
				route.AdamID != "" && route.AdamID != "0" &&
				attempts < defaultMaxRetryAttempts &&
				nowAfter.Before(retryDeadline) {
				var untriedRegs, allRegs []string
				for _, s := range allSources {
					if !s.Enabled {
						continue
					}
					allRegs = append(allRegs, s.Regions...)
					if !tried[s.ID] {
						untriedRegs = append(untriedRegs, s.Regions...)
					}
				}
				untriedRegs = NormalizeRegionsList(untriedRegs)
				allRegs = NormalizeRegionsList(allRegs)
				if len(untriedRegs) > 0 && (route.Kind == RouteLyrics || len(allRegs) > 1) {
					catalogProbed = true
					probe := gp.catalog.ProbeMatchingRegions(ctx, route.AdamID, untriedRegs, route.Kind == RouteLyrics)
					if probe.OK {
						allowedRegions = probe.MatchedRegions
					}
				}
			}
		}
	}

	if lastRes == nil {
		if retrySec := gp.eafp.MinThrottleRetryAfter(candidates, tried, time.Now().UnixMilli(), route.Instance, route.Kind); retrySec > 0 {
			lat := time.Since(reqStart).Milliseconds()
			gp.telemetry.RecordEvent(time.Now().UnixMilli(), route.Kind, "origin-err", 1, false, &lat)
			return RelayResult{
				Status:      http.StatusTooManyRequests,
				ContentType: "application/json; charset=utf-8",
				Body:        []byte(`{"code":429,"msg":"per-source rate limit reached; retry shortly"}`),
				Headers:     map[string]string{"x-relay-cache": "MISS", "retry-after": strconv.Itoa(retrySec)},
			}
		}
	}

	finalRes := lastPrimaryRes
	if finalRes == nil {
		finalRes = lastRes
	}
	if finalRes != nil {
		lat := time.Since(reqStart).Milliseconds()
		gp.telemetry.RecordEvent(time.Now().UnixMilli(), route.Kind, "origin-err", 1, attempts > 1, &lat)
		return *finalRes
	}

	return RelayResult{
		Status:      http.StatusServiceUnavailable,
		ContentType: "application/json; charset=utf-8",
		Body:        []byte(`{"code":503,"msg":"no enabled source available"}`),
		Headers:     map[string]string{"x-relay-cache": "MISS"},
	}
}

func (gp *GatewayProxy) callLocalSource(ctx context.Context, src UnifiedSource, upstreamPath string, routeKind RouteKind, timeout time.Duration) RelayResult {
	p := src.Process
	if p != nil {
		atomic.AddInt64(&p.ActiveConn, 1)
		atomic.AddUint64(&p.TotalRequests, 1)
		defer atomic.AddInt64(&p.ActiveConn, -1)
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, src.URL+upstreamPath, nil)
	if err != nil {
		return RelayResult{
			Status:      http.StatusBadGateway,
			ContentType: "application/json; charset=utf-8",
			Body:        []byte(`{"code":502,"msg":"invalid local request"}`),
			Headers:     map[string]string{"x-relay-cache": "MISS", "x-relay-source": "local:" + src.ID},
		}
	}
	req.Header.Set("Accept", "application/json")

	resp, err := gp.localTransport.RoundTrip(req)
	if err != nil {
		st := http.StatusBadGateway
		msg := "local worker unavailable"
		if errors.Is(err, context.DeadlineExceeded) || reqCtx.Err() == context.DeadlineExceeded {
			st = http.StatusGatewayTimeout
			msg = "local worker timed out"
		}
		body, _ := json.Marshal(map[string]any{"code": st, "msg": msg})
		return RelayResult{
			Status:      st,
			ContentType: "application/json; charset=utf-8",
			Body:        body,
			Headers:     map[string]string{"x-relay-cache": "MISS", "x-relay-source": "local:" + src.ID},
		}
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	_ = resp.Body.Close()
	if p != nil {
		atomic.AddUint64(&p.ProxyBytesSent, uint64(len(body)))
	}
	if readErr != nil {
		return RelayResult{
			Status:      http.StatusBadGateway,
			ContentType: "application/json; charset=utf-8",
			Body:        []byte(`{"code":502,"msg":"failed reading local worker response"}`),
			Headers:     map[string]string{"x-relay-cache": "MISS", "x-relay-source": "local:" + src.ID},
		}
	}

	if routeKind == RouteKey || routeKind == RoutePrefetchKey {
		return NormalizeKeyResponse(resp.StatusCode, body, "local:"+src.ID)
	}
	hdrs := map[string]string{
		"x-relay-cache":  "MISS",
		"x-relay-source": "local:" + src.ID,
	}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		hdrs["retry-after"] = ra
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	return RelayResult{Status: resp.StatusCode, ContentType: ct, Body: body, Headers: hdrs}
}

func appendRegionParam(upstreamPath string, region string) string {
	if region == "" {
		return upstreamPath
	}
	u, err := url.Parse("https://res.internal" + upstreamPath)
	if err != nil {
		return upstreamPath
	}
	q := u.Query()
	if q.Get("region") != "" {
		return upstreamPath
	}
	q.Set("region", region)
	return u.Path + "?" + q.Encode()
}

func (gp *GatewayProxy) callRelaySource(ctx context.Context, src UnifiedSource, method string, upstreamPath string, reqBody []byte, routeKind RouteKind, timeout time.Duration) RelayResult {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if method == "" {
		method = http.MethodGet
	}
	var bodyReader io.Reader
	if len(reqBody) > 0 {
		bodyReader = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, src.URL+upstreamPath, bodyReader)
	if err != nil {
		return RelayResult{
			Status:      http.StatusBadGateway,
			ContentType: "application/json; charset=utf-8",
			Body:        []byte(`{"code":502,"msg":"invalid relay request"}`),
			Headers:     map[string]string{"x-relay-cache": "MISS", "x-relay-source": "relay:" + src.ID},
		}
	}
	req.Header.Set("Accept", "application/json")
	if len(reqBody) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if src.Token != "" {
		req.Header.Set("Authorization", "Bearer "+src.Token)
	}

	resp, err := gp.relayTransport.RoundTrip(req)
	if err != nil {
		st := http.StatusBadGateway
		msg := "upstream relay unavailable"
		if errors.Is(err, context.DeadlineExceeded) || reqCtx.Err() == context.DeadlineExceeded {
			st = http.StatusGatewayTimeout
			msg = "upstream relay timed out"
		}
		body, _ := json.Marshal(map[string]any{"code": st, "msg": msg})
		return RelayResult{
			Status:      st,
			ContentType: "application/json; charset=utf-8",
			Body:        body,
			Headers:     map[string]string{"x-relay-cache": "MISS", "x-relay-source": "relay:" + src.ID},
		}
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	_ = resp.Body.Close()
	if readErr != nil {
		return RelayResult{
			Status:      http.StatusBadGateway,
			ContentType: "application/json; charset=utf-8",
			Body:        []byte(`{"code":502,"msg":"failed reading relay response"}`),
			Headers:     map[string]string{"x-relay-cache": "MISS", "x-relay-source": "relay:" + src.ID},
		}
	}

	if routeKind == RouteKey || routeKind == RoutePrefetchKey {
		return NormalizeKeyResponse(resp.StatusCode, body, "relay:"+src.ID)
	}
	hdrs := map[string]string{
		"x-relay-cache":  "MISS",
		"x-relay-source": "relay:" + src.ID,
	}
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		hdrs["retry-after"] = ra
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	return RelayResult{Status: resp.StatusCode, ContentType: ct, Body: body, Headers: hdrs}
}

func (gp *GatewayProxy) ProbeRelayBridge(ctx context.Context, bridge UnifiedSource) BridgeProbeSummary {
	t0 := time.Now()
	res := gp.callRelaySource(ctx, bridge, http.MethodGet, "/status", nil, RouteStatus, 8*time.Second)
	elapsed := time.Since(t0).Milliseconds()

	var raw any
	_ = json.Unmarshal(res.Body, &raw)

	var env struct {
		Code int `json:"code"`
		Data struct {
			Ready        bool     `json:"ready"`
			Status       bool     `json:"status"`
			ClientCount  int      `json:"clientCount"`
			Regions      []string `json:"regions"`
			Capabilities struct {
				KeyFormats []string `json:"keyFormats"`
			} `json:"capabilities"`
		} `json:"data"`
	}
	ok := res.Status == http.StatusOK && json.Unmarshal(res.Body, &env) == nil && env.Code == 0
	regions := NormalizeRegionsList(env.Data.Regions)
	cc := env.Data.ClientCount
	if cc == 0 && len(regions) > 0 {
		cc = 1
	}
	return BridgeProbeSummary{
		OK:          ok,
		Status:      res.Status,
		ElapsedMs:   elapsed,
		Ready:       env.Data.Ready || env.Data.Status || len(regions) > 0,
		Regions:     regions,
		KeyFormats:  env.Data.Capabilities.KeyFormats,
		ClientCount: cc,
		Raw:         raw,
	}
}

func (gp *GatewayProxy) executeAggregatedStatus(ctx context.Context, allSources []UnifiedSource, eff EffectiveConfig) RelayResult {
	nowMs := time.Now().UnixMilli()
	regionSet := make(map[string]struct{})
	readyCount := 0
	degradedCount := 0

	var relays []UnifiedSource
	for _, s := range allSources {
		if !s.Enabled {
			continue
		}
		if s.Kind == SourceKindLocal {
			if gp.eafp.IsDegraded(s.ID, nowMs) {
				degradedCount++
			} else {
				readyCount++
			}
			for _, r := range s.Regions {
				regionSet[r] = struct{}{}
			}
		} else {
			relays = append(relays, s)
		}
	}

	if len(relays) > 0 {
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, r := range relays {
			bridge := r
			wg.Add(1)
			go func() {
				defer wg.Done()
				if len(bridge.Regions) > 0 {
					deg := gp.eafp.IsDegraded(bridge.ID, nowMs)
					mu.Lock()
					if deg {
						degradedCount++
					} else {
						readyCount++
					}
					for _, reg := range bridge.Regions {
						regionSet[reg] = struct{}{}
					}
					mu.Unlock()
					return
				}
				pr := gp.ProbeRelayBridge(ctx, bridge)
				mu.Lock()
				if pr.OK {
					c := pr.ClientCount
					if c < 1 {
						c = 1
					}
					readyCount += c
				} else {
					degradedCount++
				}
				for _, reg := range pr.Regions {
					regionSet[reg] = struct{}{}
				}
				mu.Unlock()
			}()
		}
		wg.Wait()
	}

	regions := make([]string, 0, len(regionSet))
	for r := range regionSet {
		regions = append(regions, r)
	}
	regions = NormalizeRegionsList(regions)

	body, _ := json.Marshal(map[string]any{
		"code": 0,
		"msg":  "SUCCESS",
		"data": map[string]any{
			"ready":       readyCount > 0,
			"status":      readyCount > 0,
			"clientCount": readyCount,
			"degraded":    degradedCount,
			"regions":     regions,
			"name":        "hiro-manager-go",
			"capabilities": map[string]any{
				"key":        true,
				"keyFormats": eff.Output.KeyFormats,
			},
		},
	})
	return RelayResult{
		Status:      http.StatusOK,
		ContentType: "application/json; charset=utf-8",
		Body:        body,
		Headers:     map[string]string{"x-relay-cache": "MISS", "x-relay-source": "pool"},
	}
}

func (gp *GatewayProxy) StartRegionalProxy(ctx context.Context, region string, addr string) (*http.Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gp.ServePublic(w, r, region, KeyFormatCBCS, true)
		}),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 90 * time.Second,
		IdleTimeout:  120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	go func() {
		log.Printf("[PROXY-%s] listening on http://%s", strings.ToUpper(region), addr)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[PROXY-%s] stopped: %v", strings.ToUpper(region), err)
		}
	}()
	return srv, nil
}