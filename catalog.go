package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	catalogTTLMs             = 24 * 60 * 60 * 1000
	catalogMaxMemEntries     = 8192
	catalogTokenBackoffMs    = 60 * 1000
	catalogProbeConcurrency  = 6
	catalogTokenExpiryMargin = 5 * 60 * 1000
)

var (
	reIndexJS     = regexp.MustCompile(`/assets/index~[^"'\s/]+\.js|/assets/index[^"'\s/]+\.js`)
	reJWTFallback = regexp.MustCompile(`eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+`)
)

type CatalogProbeResult struct {
	OK             bool
	MatchedRegions map[string]struct{}
	AnyProbed      bool
}

type catalogMemItem struct {
	info      CatalogCacheEntry
	expiresAt int64
}

type catalogInflight struct {
	done chan struct{}
	info *CatalogCacheEntry
}

type CatalogProbe struct {
	client        *http.Client
	store         *Store
	tokenProvider func(context.Context) string

	mu            sync.Mutex
	memCache      map[string]catalogMemItem
	inflight      map[string]*catalogInflight
	cachedToken   string
	tokenExpMs    int64
	tokenFailTill int64
	tokenFlight   chan struct{}
}

func NewCatalogProbe(store *Store, tokenProvider func(context.Context) string) *CatalogProbe {
	return &CatalogProbe{
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
		store:         store,
		tokenProvider: tokenProvider,
		memCache:      make(map[string]catalogMemItem, 512),
		inflight:      make(map[string]*catalogInflight),
	}
}

func parseJWTExpiryMs(token string) int64 {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return 0
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil || claims.Exp <= 0 {
		return 0
	}
	return claims.Exp * 1000
}

func parseCatalogAPIResponse(status int, body []byte) (CatalogCacheEntry, bool, bool) {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return CatalogCacheEntry{}, false, true
	}
	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil || parsed == nil {
		return CatalogCacheEntry{}, false, false
	}
	if status == http.StatusOK {
		dataSlice, ok := parsed["data"].([]any)
		if !ok {
			return CatalogCacheEntry{}, false, false
		}
		if len(dataSlice) == 0 {
			return CatalogCacheEntry{Available: false, HasLyrics: false}, true, false
		}
		first, _ := dataSlice[0].(map[string]any)
		attrs, _ := first["attributes"].(map[string]any)
		hasLyr, _ := attrs["hasLyrics"].(bool)
		return CatalogCacheEntry{Available: true, HasLyrics: hasLyr}, true, false
	}
	if status == http.StatusNotFound {
		errs, ok := parsed["errors"].([]any)
		if ok {
			for _, item := range errs {
				m, _ := item.(map[string]any)
				if fmt.Sprint(m["status"]) == "404" || fmt.Sprint(m["code"]) == "40400" {
					return CatalogCacheEntry{Available: false, HasLyrics: false}, true, false
				}
			}
		}
	}
	return CatalogCacheEntry{}, false, false
}

func (cp *CatalogProbe) getCached(key string, nowMs int64) (CatalogCacheEntry, bool) {
	cp.mu.Lock()
	if item, ok := cp.memCache[key]; ok {
		if item.expiresAt > nowMs {
			cp.mu.Unlock()
			return item.info, true
		}
		delete(cp.memCache, key)
	}
	cp.mu.Unlock()

	if cp.store != nil {
		if entry := cp.store.GetCatalog(key, nowMs); entry != nil {
			cp.setCached(key, *entry, nowMs, false)
			return *entry, true
		}
	}
	return CatalogCacheEntry{}, false
}

func (cp *CatalogProbe) setCached(key string, entry CatalogCacheEntry, nowMs int64, writeDB bool) {
	cp.mu.Lock()
	if len(cp.memCache) >= catalogMaxMemEntries {
		for k, v := range cp.memCache {
			if v.expiresAt <= nowMs || len(cp.memCache) >= catalogMaxMemEntries {
				delete(cp.memCache, k)
				if len(cp.memCache) < catalogMaxMemEntries*3/4 {
					break
				}
			}
		}
	}
	cp.memCache[key] = catalogMemItem{info: entry, expiresAt: nowMs + catalogTTLMs}
	cp.mu.Unlock()

	if writeDB && cp.store != nil {
		cp.store.SetCatalog(key, entry, catalogTTLMs, nowMs)
	}
}

func (cp *CatalogProbe) rememberToken(token string) {
	nowMs := time.Now().UnixMilli()
	exp := nowMs + catalogTTLMs
	if jwtExp := parseJWTExpiryMs(token); jwtExp > nowMs+catalogTokenExpiryMargin && jwtExp-catalogTokenExpiryMargin < exp {
		exp = jwtExp - catalogTokenExpiryMargin
	}
	cp.mu.Lock()
	cp.cachedToken = token
	cp.tokenExpMs = exp
	cp.tokenFailTill = 0
	cp.mu.Unlock()
}

func (cp *CatalogProbe) getToken(ctx context.Context) string {
	nowMs := time.Now().UnixMilli()
	cp.mu.Lock()
	if cp.cachedToken != "" && cp.tokenExpMs > nowMs {
		tok := cp.cachedToken
		cp.mu.Unlock()
		return tok
	}
	if cp.tokenFailTill > nowMs {
		cp.mu.Unlock()
		return ""
	}
	if cp.tokenFlight != nil {
		ch := cp.tokenFlight
		cp.mu.Unlock()
		select {
		case <-ch:
			cp.mu.Lock()
			tok := cp.cachedToken
			cp.mu.Unlock()
			return tok
		case <-ctx.Done():
			return ""
		}
	}
	ch := make(chan struct{})
	cp.tokenFlight = ch
	cp.mu.Unlock()

	defer func() {
		cp.mu.Lock()
		cp.tokenFlight = nil
		cp.mu.Unlock()
		close(ch)
	}()

	if cp.tokenProvider != nil {
		if tok := strings.TrimSpace(cp.tokenProvider(ctx)); tok != "" {
			cp.rememberToken(tok)
			return tok
		}
	}
	if tok := cp.scrapeWebToken(ctx); tok != "" {
		cp.rememberToken(tok)
		return tok
	}

	cp.mu.Lock()
	cp.tokenFailTill = time.Now().UnixMilli() + catalogTokenBackoffMs
	cp.mu.Unlock()
	return ""
}

func (cp *CatalogProbe) scrapeWebToken(ctx context.Context) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://music.apple.com", nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "text/html")
	resp, err := cp.client.Do(req)
	if err != nil {
		return ""
	}
	htmlBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	m := reIndexJS.FindString(string(htmlBytes))
	if m == "" {
		return ""
	}

	jsReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://music.apple.com"+m, nil)
	if err != nil {
		return ""
	}
	jsReq.Header.Set("Accept", "application/javascript")
	jsResp, err := cp.client.Do(jsReq)
	if err != nil {
		return ""
	}
	jsBytes, _ := io.ReadAll(io.LimitReader(jsResp.Body, 8<<20))
	_ = jsResp.Body.Close()
	if jsResp.StatusCode != http.StatusOK {
		return ""
	}
	return reJWTFallback.FindString(string(jsBytes))
}

func (cp *CatalogProbe) lookupOne(ctx context.Context, adamID, region string, mv bool, token string) *CatalogCacheEntry {
	prefix := "song"
	kind := "songs"
	if mv {
		prefix = "mv"
		kind = "music-videos"
	}
	key := prefix + "/" + region + "/" + adamID
	nowMs := time.Now().UnixMilli()
	if cached, ok := cp.getCached(key, nowMs); ok {
		return &cached
	}

	cp.mu.Lock()
	if f, exists := cp.inflight[key]; exists {
		cp.mu.Unlock()
		select {
		case <-f.done:
			return f.info
		case <-ctx.Done():
			return nil
		}
	}
	f := &catalogInflight{done: make(chan struct{})}
	cp.inflight[key] = f
	cp.mu.Unlock()

	defer func() {
		cp.mu.Lock()
		delete(cp.inflight, key)
		cp.mu.Unlock()
		close(f.done)
	}()

	apiURL := fmt.Sprintf("https://amp-api.music.apple.com/v1/catalog/%s/%s/%s", url.PathEscape(region), kind, url.PathEscape(adamID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "https://music.apple.com")
	req.Header.Set("Accept", "application/json")

	resp, err := cp.client.Do(req)
	if err != nil {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()

	info, ok, authRej := parseCatalogAPIResponse(resp.StatusCode, body)
	if !ok {
		if authRej {
			cp.mu.Lock()
			cp.cachedToken = ""
			cp.tokenExpMs = 0
			cp.mu.Unlock()
		}
		return nil
	}
	cp.setCached(key, info, time.Now().UnixMilli(), true)
	f.info = &info
	return &info
}

func (cp *CatalogProbe) probeKind(ctx context.Context, adamID string, regions []string, mv bool, needLyrics bool, token string) (bool, map[string]struct{}) {
	matched := make(map[string]struct{})
	var mu sync.Mutex
	var anyOK bool

	workers := catalogProbeConcurrency
	if len(regions) < workers {
		workers = len(regions)
	}
	jobs := make(chan string, len(regions))
	for _, r := range regions {
		jobs <- r
	}
	close(jobs)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for reg := range jobs {
				if ctx.Err() != nil {
					return
				}
				info := cp.lookupOne(ctx, adamID, reg, mv, token)
				if info == nil {
					continue
				}
				mu.Lock()
				anyOK = true
				if info.Available && (!needLyrics || info.HasLyrics) {
					matched[reg] = struct{}{}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return anyOK, matched
}

func (cp *CatalogProbe) ProbeMatchingRegions(ctx context.Context, adamID string, regions []string, needLyrics bool) CatalogProbeResult {
	cleanID := strings.TrimSpace(adamID)
	unique := NormalizeRegionsList(regions)
	if cleanID == "" || cleanID == "0" || len(unique) == 0 {
		return CatalogProbeResult{MatchedRegions: make(map[string]struct{})}
	}

	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	token := cp.getToken(probeCtx)
	if token == "" {
		return CatalogProbeResult{MatchedRegions: make(map[string]struct{})}
	}

	songOK, songMatched := cp.probeKind(probeCtx, cleanID, unique, false, needLyrics, token)
	if len(songMatched) > 0 || needLyrics {
		return CatalogProbeResult{
			OK:             songOK,
			MatchedRegions: songMatched,
			AnyProbed:      true,
		}
	}
	if !songOK {
		return CatalogProbeResult{OK: false, MatchedRegions: make(map[string]struct{}), AnyProbed: true}
	}

	mvOK, mvMatched := cp.probeKind(probeCtx, cleanID, unique, true, false, token)
	return CatalogProbeResult{
		OK:             songOK || mvOK,
		MatchedRegions: mvMatched,
		AnyProbed:      true,
	}
}