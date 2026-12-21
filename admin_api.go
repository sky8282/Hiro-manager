package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type AdminAPI struct {
	auth      *AuthService
	store     *Store
	manager   *Manager
	proxy     *GatewayProxy
	cache     *TieredCache
	eafp      *EafpPoolTracker
	telemetry *TelemetryService

	pubRateMu sync.Mutex
	pubHits   map[string][]int64
}

func NewAdminAPI(
	auth *AuthService,
	store *Store,
	manager *Manager,
	proxy *GatewayProxy,
	cache *TieredCache,
	eafp *EafpPoolTracker,
	telemetry *TelemetryService,
) *AdminAPI {
	return &AdminAPI{
		auth:      auth,
		store:     store,
		manager:   manager,
		proxy:     proxy,
		cache:     cache,
		eafp:      eafp,
		telemetry: telemetry,
		pubHits:   make(map[string][]int64),
	}
}

func adminReply(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func decodeBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 2<<20)).Decode(dst)
}

func (api *AdminAPI) allowPublicLogin(ipKey string) bool {
	nowMs := time.Now().UnixMilli()
	api.pubRateMu.Lock()
	defer api.pubRateMu.Unlock()
	list := pruneTimestamps(api.pubHits[ipKey], nowMs-10*60_000)
	if len(list) >= 5 {
		api.pubHits[ipKey] = list
		return false
	}
	api.pubHits[ipKey] = append(list, nowMs)
	return true
}

func (api *AdminAPI) buildAdminOverview(rng TelemetryRange) map[string]any {
	nowMs := time.Now().UnixMilli()
	eff := ResolveEffectiveConfig(api.manager.AppCfg.Server, api.store.LoadRuntimeConfig())
	sources := api.manager.ListUnifiedSources(eff)
	activeGlobal, missMin, activeClients := api.proxy.MetricsSnapshot()
	return map[string]any{
		"ok":              true,
		"role":            RoleAdmin,
		"routingStrategy": eff.RoutingStrategy,
		"cacheEpoch":      eff.CacheEpoch,
		"output":          eff.Output,
		"m3u8CacheSec":    eff.M3U8CacheSec,
		"access": map[string]any{
			"allowedOrigins":   eff.AllowedOrigins,
			"enforceOrigin":    eff.EnforceOrigin,
			"requireCompatKey": eff.RequireCompatKey,
		},
		"limits": eff.Limits,
		"metrics": map[string]any{
			"cache":                api.cache.Stats(nowMs),
			"activeGlobalInFlight": activeGlobal,
			"globalMissLastMinute": missMin,
			"activeClients24h":     activeClients,
		},
		"telemetry": api.telemetry.Query(rng, nowMs),
		"sources":   sources,
		"processes": api.manager.GetSnapshotsForSession(&AuthSession{Role: RoleAdmin}),
	}
}

func (api *AdminAPI) buildUserOverview(sess *AuthSession) map[string]any {
	u, _ := api.store.GetUserByID(sess.UserID)
	compatKey := ""
	if u != nil {
		compatKey = u.CompatKey
	}
	return map[string]any{
		"ok":              true,
		"role":            sess.Role,
		"userId":          sess.UserID,
		"email":           sess.Email,
		"compatKey":       compatKey,
		"compatKeyActive": api.manager.HasHealthyAccountForOwner(sess.UserID),
		"maxAccounts":     api.manager.AppCfg.Server.MaxAccountsPerUser,
		"processes":       api.manager.GetSnapshotsForSession(sess),
	}
}

func (api *AdminAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimRight(r.URL.Path, "/")
	method := strings.ToUpper(r.Method)

	switch path {
	case "/_admin/auth/session":
		if method != http.MethodGet {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		if !api.auth.IsEnabled() {
			adminReply(w, http.StatusOK, map[string]any{
				"ok":            true,
				"enabled":       false,
				"authenticated": false,
				"publicLogin":   false,
			})
			return
		}
		sess, _, _ := api.auth.CheckAuth(r)
		if sess == nil {
			adminReply(w, http.StatusOK, map[string]any{
				"ok":            true,
				"enabled":       true,
				"authenticated": false,
				"publicLogin":   api.auth.PublicLoginEnabled(),
			})
			return
		}
		compatKey := ""
		if sess.Role != RoleAdmin {
			if u, _ := api.store.GetUserByID(sess.UserID); u != nil {
				compatKey = u.CompatKey
			}
		}
		adminReply(w, http.StatusOK, map[string]any{
			"ok":            true,
			"enabled":       true,
			"authenticated": true,
			"publicLogin":   api.auth.PublicLoginEnabled(),
			"userId":        sess.UserID,
			"email":         sess.Email,
			"role":          sess.Role,
			"compatKey":     compatKey,
		})
		return

	case "/_admin/auth/login":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		if !api.auth.CheckSameOrigin(r) {
			adminReply(w, http.StatusForbidden, map[string]any{"ok": false, "msg": "cross-origin login rejected"})
			return
		}
		var body struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if err := decodeBody(r, &body); err != nil {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "invalid json"})
			return
		}
		sess, err := api.auth.AuthenticateLogin(body.Email, body.Password)
		if err != nil {
			adminReply(w, http.StatusUnauthorized, map[string]any{"ok": false, "msg": "invalid email or password"})
			return
		}
		http.SetCookie(w, api.auth.IssueCookie(r, *sess))
		adminReply(w, http.StatusOK, map[string]any{
			"ok":            true,
			"authenticated": true,
			"role":          sess.Role,
			"email":         sess.Email,
		})
		return

	case "/_admin/auth/logout":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		http.SetCookie(w, api.auth.ClearCookie(r))
		adminReply(w, http.StatusOK, map[string]any{"ok": true})
		return

	case "/_admin/auth/claim":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		if !api.auth.CheckSameOrigin(r) {
			adminReply(w, http.StatusForbidden, map[string]any{"ok": false, "msg": "cross-origin claim rejected"})
			return
		}
		var body struct {
			ClaimCode string `json:"claimCode"`
		}
		if err := decodeBody(r, &body); err != nil || strings.TrimSpace(body.ClaimCode) == "" {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "missing claimCode"})
			return
		}
		claim, ok := api.manager.ConsumeLoginClaim(strings.TrimSpace(body.ClaimCode))
		if !ok {
			adminReply(w, http.StatusUnauthorized, map[string]any{"ok": false, "msg": "invalid or expired claimCode"})
			return
		}
		sess := AuthSession{
			UserID: claim.UserID,
			Email:  claim.Email,
			Role:   RoleUser,
			Exp:    time.Now().Unix() + SessionTTLSec,
			Method: "cookie",
		}
		http.SetCookie(w, api.auth.IssueCookie(r, sess))
		adminReply(w, http.StatusOK, map[string]any{
			"ok":        true,
			"role":      RoleUser,
			"email":     claim.Email,
			"compatKey": claim.CompatKey,
			"id":        claim.ProcessID,
			"region":    claim.Region,
		})
		return

	case "/_admin/public/login/start":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		if !api.auth.PublicLoginEnabled() {
			adminReply(w, http.StatusForbidden, map[string]any{"ok": false, "msg": "public contributor login disabled"})
			return
		}
		if !api.auth.CheckSameOrigin(r) {
			adminReply(w, http.StatusForbidden, map[string]any{"ok": false, "msg": "cross-origin request rejected"})
			return
		}
		ipKey := NormalizeClientKey(extractClientIP(r))
		if !api.allowPublicLogin(ipKey) {
			adminReply(w, http.StatusTooManyRequests, map[string]any{"ok": false, "msg": "too many login attempts; retry later"})
			return
		}
		var body struct {
			Region string `json:"region"`
		}
		_ = decodeBody(r, &body)
		proc, pubTok, err := api.manager.StartPublicLoginSession(body.Region)
		if err != nil {
			adminReply(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "msg": err.Error()})
			return
		}
		adminReply(w, http.StatusOK, map[string]any{
			"ok":          true,
			"id":          proc.ID,
			"publicToken": pubTok,
		})
		return
	}

	sess, status, msg := api.auth.CheckAuth(r)
	if status != http.StatusOK || sess == nil {
		adminReply(w, status, map[string]any{"ok": false, "msg": msg})
		return
	}

	switch path {
	case "/_admin/overview":
		if method != http.MethodGet {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		if api.auth.IsAdmin(sess) {
			rng := TelemetryRange(r.URL.Query().Get("range"))
			adminReply(w, http.StatusOK, api.buildAdminOverview(rng))
		} else {
			adminReply(w, http.StatusOK, api.buildUserOverview(sess))
		}
		return

	case "/_admin/me":
		if method != http.MethodGet {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		adminReply(w, http.StatusOK, api.buildUserOverview(sess))
		return

	case "/_admin/me/compat-key/rotate":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		if sess.Role == RoleAdmin {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "admin uses admin_password as bearer key"})
			return
		}
		newKey, err := api.store.RegenerateUserCompatKey(sess.UserID)
		if err != nil {
			adminReply(w, http.StatusInternalServerError, map[string]any{"ok": false, "msg": err.Error()})
			return
		}
		adminReply(w, http.StatusOK, map[string]any{"ok": true, "compatKey": newKey})
		return

	case "/_admin/processes/check":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		if err := decodeBody(r, &body); err != nil || strings.TrimSpace(body.ID) == "" {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "missing id"})
			return
		}
		p := api.manager.GetProcess(strings.TrimSpace(body.ID))
		if p == nil || !api.auth.CanManageProcess(sess, p.OwnerID) {
			adminReply(w, http.StatusForbidden, map[string]any{"ok": false, "msg": "forbidden"})
			return
		}
		res, err := api.manager.CheckProcessSession(r.Context(), p.ID)
		if err != nil {
			adminReply(w, http.StatusBadGateway, map[string]any{"ok": false, "msg": err.Error()})
			return
		}
		adminReply(w, http.StatusOK, map[string]any{"ok": true, "result": res})
		return
	}

	if !api.auth.IsAdmin(sess) {
		adminReply(w, http.StatusForbidden, map[string]any{"ok": false, "msg": "admin privileges required"})
		return
	}

	switch path {
	case "/_admin/metrics":
		if method != http.MethodGet {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		rng := TelemetryRange(r.URL.Query().Get("range"))
		adminReply(w, http.StatusOK, map[string]any{
			"ok":        true,
			"telemetry": api.telemetry.Query(rng, time.Now().UnixMilli()),
		})

	case "/_admin/config":
		if method != http.MethodPut && method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		var patch map[string]any
		if err := decodeBody(r, &patch); err != nil {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "invalid json"})
			return
		}
		prev := api.store.LoadRuntimeConfig()
		next := prev

		if v, ok := patch["routingStrategy"].(string); ok {
			next.RoutingStrategy = RoutingStrategy(v)
		}
		if v, ok := patch["defaultSourceId"].(string); ok {
			next.DefaultSourceID = strings.TrimSpace(v)
		}
		if v, ok := patch["outputCbcs"].(bool); ok {
			next.OutputCBCS = v
		}
		if v, ok := patch["outputAes128Cbc"].(bool); ok {
			next.OutputAES128CBC = v
		}
		if v, ok := patch["outputX86Whitebox"].(bool); ok {
			next.OutputX86 = v
		}
		if v, ok := patch["defaultKeyFormat"].(string); ok {
			next.DefaultKeyFormat = KeyFormat(v)
		}
		next.AllowedOrigins = ""
		next.EnforceOrigin = nil
		next.IPPerMinute = nil
		next.IPPerDay = nil
		next.IPConcurrency = nil
		next.GlobalConcurrency = nil
		next.GlobalPerMinute = nil

		cacheSensitive := next.DefaultSourceID != prev.DefaultSourceID ||
			next.OutputCBCS != prev.OutputCBCS ||
			next.OutputAES128CBC != prev.OutputAES128CBC ||
			next.OutputX86 != prev.OutputX86 ||
			next.DefaultKeyFormat != prev.DefaultKeyFormat
		if cacheSensitive {
			next.CacheEpoch = prev.CacheEpoch + 1
		}
		saved, err := api.store.SaveRuntimeConfig(next)
		if err != nil {
			adminReply(w, http.StatusInternalServerError, map[string]any{"ok": false, "msg": err.Error()})
			return
		}
		eff := ResolveEffectiveConfig(api.manager.AppCfg.Server, saved)
		api.proxy.SyncLimits(eff)
		adminReply(w, http.StatusOK, map[string]any{
			"ok":               true,
			"cacheInvalidated": cacheSensitive,
			"overview":         api.buildAdminOverview(Range24H),
		})

	case "/_admin/cache/purge":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		if sess.Role != RoleAdmin {
			adminReply(w, http.StatusForbidden, map[string]any{"ok": false, "msg": "admin required"})
			return
		}
		deleted := api.cache.Clear()
		next, _ := api.store.BumpCacheEpoch()
		adminReply(w, http.StatusOK, map[string]any{
			"ok":             true,
			"deletedEntries": deleted,
			"cacheEpoch":     next.CacheEpoch,
			"overview":       api.buildAdminOverview(Range24H),
		})

	case "/_admin/sources/default":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		if err := decodeBody(r, &body); err != nil || strings.TrimSpace(body.ID) == "" {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "missing source id"})
			return
		}
		cfg := api.store.LoadRuntimeConfig()
		cfg.DefaultSourceID = strings.TrimSpace(body.ID)
		cfg.CacheEpoch++
		_, _ = api.store.SaveRuntimeConfig(cfg)
		adminReply(w, http.StatusOK, map[string]any{
			"ok":              true,
			"defaultSourceId": cfg.DefaultSourceID,
			"overview":        api.buildAdminOverview(Range24H),
		})

	case "/_admin/sources/toggle":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		var body struct {
			ID      string `json:"id"`
			Enabled bool   `json:"enabled"`
		}
		if err := decodeBody(r, &body); err != nil || strings.TrimSpace(body.ID) == "" {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "missing source id"})
			return
		}
		if err := api.manager.ToggleSource(strings.TrimSpace(body.ID), body.Enabled); err != nil {
			adminReply(w, http.StatusInternalServerError, map[string]any{"ok": false, "msg": err.Error()})
			return
		}
		adminReply(w, http.StatusOK, map[string]any{
			"ok":       true,
			"id":       body.ID,
			"enabled":  body.Enabled,
			"overview": api.buildAdminOverview(Range24H),
		})

	case "/_admin/sources/reset-health":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		_ = decodeBody(r, &body)
		id := strings.TrimSpace(body.ID)
		if id != "" {
			var regs []string
			if p := api.manager.GetProcess(id); p != nil {
				regs = []string{p.Region}
			} else if rl := api.store.GetRelay(id); rl != nil {
				regs = rl.Regions
			}
			api.eafp.ResetSource(id, regs)
		} else {
			api.eafp.ResetSource("", nil)
		}
		adminReply(w, http.StatusOK, map[string]any{
			"ok":       true,
			"overview": api.buildAdminOverview(Range24H),
		})

	case "/_admin/sources/limits", "/_admin/sources/weight":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		var raw map[string]any
		if err := decodeBody(r, &raw); err != nil {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "invalid json"})
			return
		}
		id, _ := raw["id"].(string)
		id = strings.TrimSpace(id)
		if id == "" {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "missing source id"})
			return
		}
		var weight *int
		if wRaw, ok := raw["weight"]; ok {
			if f, fok := wRaw.(float64); fok {
				v := ClampWeight(int(f))
				weight = &v
			}
		}
		parseLimit := func(k string) (*int, bool) {
			v, exists := raw[k]
			if !exists {
				return nil, false
			}
			if v == nil || v == "" {
				return nil, true
			}
			if f, ok := v.(float64); ok && int(f) > 0 {
				iv := int(f)
				return &iv, true
			}
			return nil, true
		}
		maxMin, hasMaxMin := parseLimit("maxPerMinute")
		maxConc, hasMaxConc := parseLimit("maxConcurrency")
		maxPlay, hasMaxPlay := parseLimit("maxPlaybackConcurrency")

		saved, err := api.store.SetSourceLimits(id, weight, maxMin, hasMaxMin, maxConc, hasMaxConc, maxPlay, hasMaxPlay)
		if err != nil {
			adminReply(w, http.StatusInternalServerError, map[string]any{"ok": false, "msg": err.Error()})
			return
		}
		if weight != nil {
			api.eafp.ResetWeights()
		}
		adminReply(w, http.StatusOK, map[string]any{
			"ok":       true,
			"id":       id,
			"weight":   saved.Weight,
			"overview": api.buildAdminOverview(Range24H),
		})

	case "/_admin/relays/save":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		var body struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			URL        string `json:"url"`
			Token      *string `json:"token"`
			Regions    any    `json:"regions"`
			Enabled    *bool  `json:"enabled"`
			SetDefault bool   `json:"setDefault"`
			AutoProbe  *bool  `json:"autoProbe"`
		}
		if err := decodeBody(r, &body); err != nil {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "invalid json"})
			return
		}
		var rawRegs []string
		switch rv := body.Regions.(type) {
		case string:
			rawRegs = []string{rv}
		case []any:
			for _, x := range rv {
				if s, ok := x.(string); ok {
					rawRegs = append(rawRegs, s)
				}
			}
		}
		explicitTok := ""
		hasExplicitTok := body.Token != nil
		if body.Token != nil {
			explicitTok = *body.Token
		}
		saved, err := api.store.UpsertRelay(strings.TrimSpace(body.ID), body.Name, body.URL, explicitTok, hasExplicitTok, rawRegs, body.Enabled)
		if err != nil {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": err.Error()})
			return
		}
		api.eafp.ResetSource(saved.ID, nil)

		var probe *BridgeProbeSummary
		if len(saved.Regions) == 0 && (body.AutoProbe == nil || *body.AutoProbe) {
			p := api.proxy.ProbeRelayBridge(r.Context(), UnifiedSource{
				ID:    saved.ID,
				Kind:  SourceKindRelay,
				Name:  saved.Name,
				URL:   saved.URL,
				Token: saved.Token,
			})
			probe = &p
			if p.OK && len(p.Regions) > 0 {
				_ = api.store.SetRelayRegions(saved.ID, p.Regions)
				saved.Regions = p.Regions
			}
		}
		if body.SetDefault {
			cfg := api.store.LoadRuntimeConfig()
			cfg.DefaultSourceID = saved.ID
			cfg.CacheEpoch++
			_, _ = api.store.SaveRuntimeConfig(cfg)
		} else {
			_, _ = api.store.BumpCacheEpoch()
		}
		adminReply(w, http.StatusOK, map[string]any{
			"ok":       true,
			"relay":    saved,
			"probe":    probe,
			"overview": api.buildAdminOverview(Range24H),
		})

	case "/_admin/relays/probe":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		if err := decodeBody(r, &body); err != nil || strings.TrimSpace(body.ID) == "" {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "missing relay id"})
			return
		}
		rl := api.store.GetRelay(strings.TrimSpace(body.ID))
		if rl == nil {
			adminReply(w, http.StatusNotFound, map[string]any{"ok": false, "msg": "relay not found"})
			return
		}
		p := api.proxy.ProbeRelayBridge(r.Context(), UnifiedSource{
			ID:      rl.ID,
			Kind:    SourceKindRelay,
			Name:    rl.Name,
			URL:     rl.URL,
			Token:   rl.Token,
			Regions: rl.Regions,
		})
		if p.OK {
			api.eafp.ResetSource(rl.ID, nil)
			if len(p.Regions) > 0 {
				_ = api.store.SetRelayRegions(rl.ID, p.Regions)
			}
		}
		adminReply(w, http.StatusOK, map[string]any{
			"ok":       p.OK,
			"probe":    p,
			"overview": api.buildAdminOverview(Range24H),
		})

	case "/_admin/relays/delete":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		var body struct {
			ID string `json:"id"`
		}
		if err := decodeBody(r, &body); err != nil || strings.TrimSpace(body.ID) == "" {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "missing relay id"})
			return
		}
		id := strings.TrimSpace(body.ID)
		_ = api.store.DeleteRelay(id)
		_ = api.store.DeleteSourceMeta(id)
		api.eafp.ResetSource(id, nil)
		api.telemetry.DeleteSource(id)
		cfg := api.store.LoadRuntimeConfig()
		if cfg.DefaultSourceID == id {
			cfg.DefaultSourceID = ""
			cfg.CacheEpoch++
			_, _ = api.store.SaveRuntimeConfig(cfg)
		} else {
			_, _ = api.store.BumpCacheEpoch()
		}
		adminReply(w, http.StatusOK, map[string]any{
			"ok":       true,
			"overview": api.buildAdminOverview(Range24H),
		})

	case "/_admin/probe":
		if method != http.MethodPost {
			adminReply(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "msg": "method not allowed"})
			return
		}
		var body struct {
			Endpoint    string `json:"endpoint"`
			AdamID      string `json:"adamId"`
			URI         string `json:"uri"`
			Format      string `json:"format"`
			Instance    string `json:"instance"`
			Region      string `json:"region"`
			Language    string `json:"language"`
			Script      string `json:"script"`
			Syllable    string `json:"syllable"`
			BypassCache bool   `json:"bypassCache"`
		}
		if err := decodeBody(r, &body); err != nil {
			adminReply(w, http.StatusBadRequest, map[string]any{"ok": false, "msg": "invalid json"})
			return
		}
		ep := strings.TrimSpace(body.Endpoint)
		if ep == "" {
			ep = "/status"
		}
		if !strings.HasPrefix(ep, "/") {
			ep = "/" + ep
		}
		q := url.Values{}
		if body.AdamID != "" {
			q.Set("adamId", body.AdamID)
		}
		if body.URI != "" {
			q.Set("uri", body.URI)
		}
		if body.Format != "" {
			q.Set("format", body.Format)
		}
		if body.Instance != "" {
			q.Set("instance", body.Instance)
		}
		if body.Region != "" {
			q.Set("region", body.Region)
		}
		if body.Language != "" {
			q.Set("language", body.Language)
		}
		if body.Script != "" {
			q.Set("script", body.Script)
		}
		if body.Syllable != "" {
			q.Set("syllable", body.Syllable)
		}

		eff := ResolveEffectiveConfig(api.manager.AppCfg.Server, api.store.LoadRuntimeConfig())
		route, st, msg := ParseWrapperRoute(ep, q, "", eff.Output.DefaultKeyFormat, eff.Output)
		if st != http.StatusOK {
			adminReply(w, st, map[string]any{"ok": false, "status": st, "msg": msg})
			return
		}
		t0 := time.Now()
		isKey := route.Kind == RouteKey || route.Kind == RoutePrefetchKey
		var finalRes RelayResult
		if route.Kind == RoutePrefetchKey {
			finalRes = BuildPrefetchKeyResult(route.TargetKeyFormat)
		} else {
			scopedKey := ScopedCacheKey(eff.CacheEpoch, route.CacheKey)
			res, _, err := api.cache.Do(
				r.Context(),
				scopedKey,
				route.AllowL2,
				body.BypassCache || route.Instance != "",
				body.BypassCache,
				route.Kind,
				eff.M3U8CacheSec,
				func(fCtx context.Context) (RelayResult, error) {
					sources := api.manager.ListUnifiedSources(eff)
					return api.proxy.ExecutePoolRequest(fCtx, sources, eff, route, nil), nil
				},
			)
			if err != nil {
				adminReply(w, http.StatusGatewayTimeout, map[string]any{"ok": false, "msg": err.Error()})
				return
			}
			finalRes = res
			if isKey {
				finalRes = RenderKeyResult(finalRes, route.TargetKeyFormat, route.KeyURI, false, !route.ExplicitFormat && eff.Output.X86)
			}
		}
		var parsedBody any
		if err := json.Unmarshal(finalRes.Body, &parsedBody); err != nil {
			parsedBody = string(finalRes.Body)
		}
		attempts := 1
		if a, err := strconv.Atoi(finalRes.Headers["x-relay-attempts"]); err == nil && a > 0 {
			attempts = a
		}
		adminReply(w, http.StatusOK, map[string]any{
			"ok":        finalRes.Status >= 200 && finalRes.Status < 300,
			"status":    finalRes.Status,
			"cache":     finalRes.Headers["x-relay-cache"],
			"source":    finalRes.Headers["x-relay-source"],
			"keyFormat": finalRes.Headers["x-relay-key-format"],
			"failover":  finalRes.Headers["x-relay-failover"] == "1",
			"attempts":  attempts,
			"bytes":     len(finalRes.Body),
			"elapsedMs": time.Since(t0).Milliseconds(),
			"body":      parsedBody,
			"overview":  api.buildAdminOverview(Range24H),
		})

	default:
		adminReply(w, http.StatusNotFound, map[string]any{"ok": false, "msg": "unknown admin route"})
	}
}