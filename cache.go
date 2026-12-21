package main

import (
	"container/list"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

const (
	DefaultMaxL1Entries = 1024
	DefaultMaxL2Entries = 50000
)

type CacheSource string

const (
	CacheHitL1        CacheSource = "L1-HIT"
	CacheHitL2        CacheSource = "L2-HIT"
	CacheHitCoalesced CacheSource = "COALESCED"
	CacheMiss         CacheSource = "MISS"
)

type l1Entry struct {
	key         string
	status      int
	contentType string
	body        []byte
	keyFormat   string
	expiresAt   int64
}

type cacheFlight struct {
	done   chan struct{}
	result RelayResult
	err    error
}

type TieredCache struct {
	store     *Store
	maxL1     int
	maxL2     int
	mu        sync.Mutex
	ll        *list.List
	items     map[string]*list.Element
	flights   map[string]*cacheFlight
	lastClean int64
}

func NewTieredCache(store *Store, maxL1 int, maxL2 int) *TieredCache {
	if maxL1 <= 0 {
		maxL1 = DefaultMaxL1Entries
	}
	if maxL2 <= 0 {
		maxL2 = DefaultMaxL2Entries
	}
	return &TieredCache{
		store:   store,
		maxL1:   maxL1,
		maxL2:   maxL2,
		ll:      list.New(),
		items:   make(map[string]*list.Element, maxL1),
		flights: make(map[string]*cacheFlight),
	}
}

func ScopedCacheKey(epoch int64, rawKey string) string {
	return fmt.Sprintf("e%d:%s", epoch, rawKey)
}

func CacheTTLForRoute(kind RouteKind, status int, body []byte, m3u8CacheSec int) (int64, bool) {
	if status == http.StatusNotFound && kind == RouteLyrics {
		return 3600, true
	}
	if status != http.StatusOK {
		return 0, false
	}
	var env struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return 0, false
	}
	if kind == RouteLyrics && env.Code == http.StatusNotFound {
		return 3600, true
	}
	if env.Code != 0 {
		return 0, false
	}
	switch kind {
	case RouteStatus:
		return 30, false
	case RouteToken:
		var tok struct {
			MusicToken string `json:"music_token"`
		}
		if err := json.Unmarshal(env.Data, &tok); err != nil || tok.MusicToken == "" {
			return 0, false
		}
		return 15, false
	case RouteM3U8:
		if m3u8CacheSec <= 0 {
			return 0, false
		}
		return int64(m3u8CacheSec), true
	case RouteLyrics:
		return 7 * 86400, true
	case RouteKey, RoutePrefetchKey:
		return 30 * 86400, true
	default:
		return 0, false
	}
}

func (c *TieredCache) getL1Locked(key string, nowMs int64) (*l1Entry, bool) {
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	ent := el.Value.(*l1Entry)
	if ent.expiresAt <= nowMs {
		c.ll.Remove(el)
		delete(c.items, key)
		return nil, false
	}
	c.ll.MoveToFront(el)
	return ent, true
}

func (c *TieredCache) putL1Locked(ent *l1Entry) {
	if el, ok := c.items[ent.key]; ok {
		el.Value = ent
		c.ll.MoveToFront(el)
		return
	}
	el := c.ll.PushFront(ent)
	c.items[ent.key] = el
	for c.ll.Len() > c.maxL1 {
		back := c.ll.Back()
		if back == nil {
			break
		}
		old := back.Value.(*l1Entry)
		c.ll.Remove(back)
		delete(c.items, old.key)
	}
}

func (c *TieredCache) Get(key string, allowL2 bool, nowMs int64) (RelayResult, CacheSource, bool) {
	c.mu.Lock()
	if ent, ok := c.getL1Locked(key, nowMs); ok {
		bodyCopy := make([]byte, len(ent.body))
		copy(bodyCopy, ent.body)
		headers := map[string]string{
			"x-relay-cache": string(CacheHitL1),
		}
		if ent.keyFormat != "" {
			headers["x-relay-key-format"] = ent.keyFormat
		}
		c.mu.Unlock()
		return RelayResult{
			Status:      ent.status,
			ContentType: ent.contentType,
			Body:        bodyCopy,
			Headers:     headers,
		}, CacheHitL1, true
	}
	c.mu.Unlock()

	if !allowL2 || c.store == nil {
		return RelayResult{}, CacheMiss, false
	}
	hit := c.store.GetL2(key, nowMs)
	if hit == nil {
		return RelayResult{}, CacheMiss, false
	}

	c.mu.Lock()
	c.putL1Locked(&l1Entry{
		key:         key,
		status:      hit.Status,
		contentType: hit.ContentType,
		body:        hit.Body,
		keyFormat:   hit.KeyFormat,
		expiresAt:   nowMs + hit.RemainingSec*1000,
	})
	c.mu.Unlock()

	headers := map[string]string{
		"x-relay-cache":        string(CacheHitL2),
		"x-relay-l2-remaining": fmt.Sprintf("%d", hit.RemainingSec),
	}
	if hit.KeyFormat != "" {
		headers["x-relay-key-format"] = hit.KeyFormat
	}
	return RelayResult{
		Status:      hit.Status,
		ContentType: hit.ContentType,
		Body:        hit.Body,
		Headers:     headers,
	}, CacheHitL2, true
}

func (c *TieredCache) Set(key string, res RelayResult, ttlSec int64, persistL2 bool, nowMs int64) {
	if ttlSec <= 0 {
		return
	}
	ct := res.ContentType
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	keyFmt := ""
	if res.Headers != nil {
		keyFmt = res.Headers["x-relay-key-format"]
	}
	bodyCopy := make([]byte, len(res.Body))
	copy(bodyCopy, res.Body)

	c.mu.Lock()
	c.putL1Locked(&l1Entry{
		key:         key,
		status:      res.Status,
		contentType: ct,
		body:        bodyCopy,
		keyFormat:   keyFmt,
		expiresAt:   nowMs + ttlSec*1000,
	})
	c.mu.Unlock()

	if persistL2 && c.store != nil {
		c.store.SetL2(key, res.Status, ct, bodyCopy, keyFmt, ttlSec, nowMs)
	}
}

func (c *TieredCache) Do(
	ctx context.Context,
	key string,
	allowL2 bool,
	bypassRead bool,
	skipWrite bool,
	kind RouteKind,
	m3u8CacheSec int,
	fn func(context.Context) (RelayResult, error),
) (RelayResult, CacheSource, error) {
	nowMs := time.Now().UnixMilli()
	if !bypassRead {
		if res, src, ok := c.Get(key, allowL2, nowMs); ok {
			return res, src, nil
		}
	}

	c.mu.Lock()
	if !bypassRead {
		if ent, ok := c.getL1Locked(key, time.Now().UnixMilli()); ok {
			bodyCopy := make([]byte, len(ent.body))
			copy(bodyCopy, ent.body)
			headers := map[string]string{"x-relay-cache": string(CacheHitL1)}
			if ent.keyFormat != "" {
				headers["x-relay-key-format"] = ent.keyFormat
			}
			c.mu.Unlock()
			return RelayResult{
				Status:      ent.status,
				ContentType: ent.contentType,
				Body:        bodyCopy,
				Headers:     headers,
			}, CacheHitL1, nil
		}
		if f, exists := c.flights[key]; exists {
			c.mu.Unlock()
			select {
			case <-f.done:
				if f.err != nil {
					return RelayResult{}, CacheHitCoalesced, f.err
				}
				return cloneRelayResult(f.result, string(CacheHitCoalesced)), CacheHitCoalesced, nil
			case <-ctx.Done():
				return RelayResult{}, CacheMiss, ctx.Err()
			}
		}
	}

	f := &cacheFlight{done: make(chan struct{})}
	if !bypassRead {
		c.flights[key] = f
	}
	c.mu.Unlock()

	go func() {
		defer func() {
			if !bypassRead {
				c.mu.Lock()
				if c.flights[key] == f {
					delete(c.flights, key)
				}
				c.mu.Unlock()
			}
			close(f.done)
		}()

		flightCtx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
		defer cancel()
		res, err := fn(flightCtx)
		f.result = res
		f.err = err
		if err == nil && !skipWrite {
			ttlSec, persist := CacheTTLForRoute(kind, res.Status, res.Body, m3u8CacheSec)
			if ttlSec > 0 {
				c.Set(key, res, ttlSec, persist && allowL2, time.Now().UnixMilli())
			}
		}
	}()

	select {
	case <-f.done:
		return f.result, CacheMiss, f.err
	case <-ctx.Done():
		return RelayResult{}, CacheMiss, ctx.Err()
	}
}

func cloneRelayResult(src RelayResult, cacheHeader string) RelayResult {
	bodyCopy := make([]byte, len(src.Body))
	copy(bodyCopy, src.Body)
	hdrs := make(map[string]string, len(src.Headers)+1)
	for k, v := range src.Headers {
		hdrs[k] = v
	}
	if cacheHeader != "" {
		hdrs["x-relay-cache"] = cacheHeader
	}
	return RelayResult{
		Status:      src.Status,
		ContentType: src.ContentType,
		Body:        bodyCopy,
		Headers:     hdrs,
	}
}

func (c *TieredCache) Clear() int64 {
	c.mu.Lock()
	c.ll.Init()
	c.items = make(map[string]*list.Element, c.maxL1)
	c.mu.Unlock()
	if c.store != nil {
		return c.store.ClearL2()
	}
	return 0
}

func (c *TieredCache) Sweep(nowMs int64) int64 {
	c.mu.Lock()
	for el := c.ll.Back(); el != nil; {
		prev := el.Prev()
		ent := el.Value.(*l1Entry)
		if ent.expiresAt <= nowMs {
			c.ll.Remove(el)
			delete(c.items, ent.key)
		}
		el = prev
	}
	c.mu.Unlock()
	if c.store != nil {
		c.store.SweepCatalog(nowMs)
		return c.store.SweepL2(nowMs, c.maxL2)
	}
	return 0
}

func (c *TieredCache) Stats(nowMs int64) CacheStats {
	c.mu.Lock()
	memActive := 0
	for _, el := range c.items {
		if el.Value.(*l1Entry).expiresAt > nowMs {
			memActive++
		}
	}
	c.mu.Unlock()

	var sqliteEntries, sqliteBytes int64
	if c.store != nil {
		sqliteEntries, sqliteBytes = c.store.StatsL2(nowMs)
	}
	return CacheStats{
		MemoryEntries:    memActive,
		SQLiteEntries:    sqliteEntries,
		SQLiteBytes:      sqliteBytes,
		MaxMemoryEntries: c.maxL1,
		MaxSQLiteEntries: c.maxL2,
	}
}

func (c *TieredCache) StartCleaner(ctx context.Context) {
	sweepTicker := time.NewTicker(5 * time.Minute)
	vacTicker := time.NewTicker(24 * time.Hour)
	go func() {
		defer sweepTicker.Stop()
		defer vacTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-sweepTicker.C:
				c.Sweep(time.Now().UnixMilli())
			case <-vacTicker.C:
				if c.store != nil {
					c.store.IncrementalVacuum(256)
				}
			}
		}
	}()
}