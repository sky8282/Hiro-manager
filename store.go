package main

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

type L2CacheHit struct {
	Status       int
	ContentType  string
	Body         []byte
	KeyFormat    string
	RemainingSec int64
}

type CatalogCacheEntry struct {
	Available bool
	HasLyrics bool
}

type MetricDelta struct {
	Total        int64
	L1Hits       int64
	L2Hits       int64
	Coalesced    int64
	OriginOK     int64
	OriginErr    int64
	Failovers    int64
	LatencySumMs int64
	LatencyCount int64
	EPKey        int64
	EPM3U8       int64
	EPLyrics     int64
	EPStatus     int64
	EPToken      int64
}

type Store struct {
	db        *sql.DB
	mu        sync.Mutex
	cfgMu     sync.RWMutex
	cfgCached *RuntimeConfig
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func OpenStore(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		dbPath = "hiro_manager.db"
	}
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=auto_vacuum(INCREMENTAL)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	s := &Store{db: db}
	if err := s.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) initSchema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			email TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'user',
			compat_key TEXT NOT NULL UNIQUE,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS processes (
			id TEXT PRIMARY KEY,
			owner_id TEXT NOT NULL DEFAULT '',
			owner_email TEXT NOT NULL DEFAULT '',
			region TEXT NOT NULL,
			host TEXT NOT NULL DEFAULT '127.0.0.1',
			port TEXT NOT NULL,
			base_dir TEXT NOT NULL,
			proxy TEXT NOT NULL DEFAULT '',
			restart_patterns_json TEXT NOT NULL DEFAULT '[]',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_processes_owner ON processes(owner_id)`,
		`CREATE TABLE IF NOT EXISTS relay_sources (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			url TEXT NOT NULL,
			token TEXT NOT NULL DEFAULT '',
			regions_json TEXT NOT NULL DEFAULT '[]',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS source_meta (
			id TEXT PRIMARY KEY,
			enabled INTEGER NOT NULL DEFAULT 1,
			weight INTEGER NOT NULL DEFAULT 1,
			max_per_minute INTEGER,
			max_concurrency INTEGER,
			max_playback_concurrency INTEGER,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS runtime_config (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			json TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS l2_cache (
			cache_key TEXT PRIMARY KEY,
			status INTEGER NOT NULL,
			content_type TEXT NOT NULL,
			body BLOB NOT NULL,
			key_format TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL,
			touched_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_l2_cache_expires ON l2_cache(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_l2_cache_touched ON l2_cache(touched_at)`,
		`CREATE TABLE IF NOT EXISTS catalog_cache (
			cache_key TEXT PRIMARY KEY,
			available INTEGER NOT NULL,
			has_lyrics INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_catalog_cache_expires ON catalog_cache(expires_at)`,
		`CREATE TABLE IF NOT EXISTS metrics_buckets (
			granularity TEXT NOT NULL,
			bucket_ts INTEGER NOT NULL,
			total INTEGER NOT NULL DEFAULT 0,
			l1_hits INTEGER NOT NULL DEFAULT 0,
			l2_hits INTEGER NOT NULL DEFAULT 0,
			coalesced INTEGER NOT NULL DEFAULT 0,
			origin_ok INTEGER NOT NULL DEFAULT 0,
			origin_err INTEGER NOT NULL DEFAULT 0,
			failovers INTEGER NOT NULL DEFAULT 0,
			latency_sum_ms INTEGER NOT NULL DEFAULT 0,
			latency_count INTEGER NOT NULL DEFAULT 0,
			ep_key INTEGER NOT NULL DEFAULT 0,
			ep_m3u8 INTEGER NOT NULL DEFAULT 0,
			ep_lyrics INTEGER NOT NULL DEFAULT 0,
			ep_status INTEGER NOT NULL DEFAULT 0,
			ep_token INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (granularity, bucket_ts)
		)`,
		`CREATE TABLE IF NOT EXISTS source_metrics (
			source_id TEXT PRIMARY KEY,
			requests INTEGER NOT NULL DEFAULT 0,
			ok_count INTEGER NOT NULL DEFAULT 0,
			fail_count INTEGER NOT NULL DEFAULT 0,
			failover_rescues INTEGER NOT NULL DEFAULT 0,
			latency_sum_ms INTEGER NOT NULL DEFAULT 0,
			latency_count INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS app_meta (
			k TEXT PRIMARY KEY,
			v TEXT NOT NULL
		)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) GetMeta(key string) string {
	var v string
	if err := s.db.QueryRow(`SELECT v FROM app_meta WHERE k = ?`, key).Scan(&v); err != nil {
		return ""
	}
	return v
}

func (s *Store) SetMeta(key, val string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT OR REPLACE INTO app_meta (k, v) VALUES (?, ?)`, key, val)
	return err
}

func (s *Store) MigrateLegacyJSON(stateFile string) error {
	if strings.TrimSpace(stateFile) == "" {
		return nil
	}
	if s.GetMeta("legacy_json_migrated") == "1" {
		return nil
	}
	existing, err := s.ListProcessConfigs()
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		_ = s.SetMeta("legacy_json_migrated", "1")
		return nil
	}
	data, err := os.ReadFile(stateFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			_ = s.SetMeta("legacy_json_migrated", "1")
			return nil
		}
		return err
	}
	var legacy []ProcessConfig
	if err := json.Unmarshal(data, &legacy); err != nil {
		return err
	}
	for _, cfg := range legacy {
		port := strings.TrimSpace(cfg.Port)
		if port == "" {
			port = strings.TrimSpace(cfg.ID)
		}
		validPort, err := NormalizePort(port)
		if err != nil {
			continue
		}
		cfg.ID = validPort
		cfg.Port = validPort
		cfg.Region = strings.ToLower(strings.TrimSpace(cfg.Region))
		if cfg.Region == "" {
			cfg.Region = "cn"
		}
		if strings.TrimSpace(cfg.Host) == "" {
			cfg.Host = "127.0.0.1"
		}
		cfg.Enabled = true
		_ = s.SaveProcessConfig(cfg)
	}
	_ = s.SetMeta("legacy_json_migrated", "1")
	return nil
}

func (s *Store) UpsertUserByEmail(email, passwordHash string, role UserRole, compatKey string) (*UserRecord, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	if normEmail == "" {
		return nil, errors.New("empty email")
	}
	now := time.Now().UnixMilli()
	s.mu.Lock()
	defer s.mu.Unlock()

	var existing UserRecord
	err := s.db.QueryRow(
		`SELECT id, email, password_hash, role, compat_key, created_at, updated_at FROM users WHERE email = ?`,
		normEmail,
	).Scan(&existing.ID, &existing.Email, &existing.PasswordHash, &existing.Role, &existing.CompatKey, &existing.CreatedAt, &existing.UpdatedAt)

	if err == nil {
		if passwordHash != "" {
			existing.PasswordHash = passwordHash
		}
		existing.UpdatedAt = now
		_, err = s.db.Exec(
			`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
			existing.PasswordHash, existing.UpdatedAt, existing.ID,
		)
		if err != nil {
			return nil, err
		}
		return &existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	if role == "" {
		role = RoleUser
	}
	if compatKey == "" {
		compatKey = "hm_" + randomHex(20)
	}
	rec := UserRecord{
		ID:           "usr_" + randomHex(8),
		Email:        normEmail,
		PasswordHash: passwordHash,
		Role:         role,
		CompatKey:    compatKey,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	_, err = s.db.Exec(
		`INSERT INTO users (id, email, password_hash, role, compat_key, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.Email, rec.PasswordHash, string(rec.Role), rec.CompatKey, rec.CreatedAt, rec.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s *Store) GetUserByEmail(email string) (*UserRecord, error) {
	normEmail := strings.ToLower(strings.TrimSpace(email))
	var u UserRecord
	var roleStr string
	err := s.db.QueryRow(
		`SELECT id, email, password_hash, role, compat_key, created_at, updated_at FROM users WHERE email = ?`,
		normEmail,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &roleStr, &u.CompatKey, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	u.Role = UserRole(roleStr)
	return &u, nil
}

func (s *Store) GetUserByID(id string) (*UserRecord, error) {
	var u UserRecord
	var roleStr string
	err := s.db.QueryRow(
		`SELECT id, email, password_hash, role, compat_key, created_at, updated_at FROM users WHERE id = ?`,
		id,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &roleStr, &u.CompatKey, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	u.Role = UserRole(roleStr)
	return &u, nil
}

func (s *Store) GetUserByCompatKey(compatKey string) (*UserRecord, error) {
	key := strings.TrimSpace(compatKey)
	if key == "" {
		return nil, nil
	}
	var u UserRecord
	var roleStr string
	err := s.db.QueryRow(
		`SELECT id, email, password_hash, role, compat_key, created_at, updated_at FROM users WHERE compat_key = ?`,
		key,
	).Scan(&u.ID, &u.Email, &u.PasswordHash, &roleStr, &u.CompatKey, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	u.Role = UserRole(roleStr)
	return &u, nil
}

func (s *Store) RegenerateUserCompatKey(userID string) (string, error) {
	newKey := "hm_" + randomHex(20)
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`UPDATE users SET compat_key = ?, updated_at = ? WHERE id = ?`,
		newKey, time.Now().UnixMilli(), userID,
	)
	if err != nil {
		return "", err
	}
	return newKey, nil
}

func (s *Store) ListProcessConfigs() ([]ProcessConfig, error) {
	rows, err := s.db.Query(
		`SELECT id, owner_id, owner_email, region, host, port, base_dir, proxy, restart_patterns_json, enabled
		 FROM processes ORDER BY region ASC, port ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []ProcessConfig
	for rows.Next() {
		var cfg ProcessConfig
		var patJSON string
		var enabledInt int
		if err := rows.Scan(
			&cfg.ID, &cfg.OwnerID, &cfg.OwnerEmail, &cfg.Region, &cfg.Host,
			&cfg.Port, &cfg.BaseDir, &cfg.Proxy, &patJSON, &enabledInt,
		); err != nil {
			continue
		}
		_ = json.Unmarshal([]byte(patJSON), &cfg.RestartPatterns)
		cfg.Enabled = enabledInt != 0
		list = append(list, cfg)
	}
	return list, nil
}

func (s *Store) SaveProcessConfig(cfg ProcessConfig) error {
	now := time.Now().UnixMilli()
	patBytes, _ := json.Marshal(cfg.RestartPatterns)
	enabledInt := 0
	if cfg.Enabled {
		enabledInt = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`INSERT INTO processes (id, owner_id, owner_email, region, host, port, base_dir, proxy, restart_patterns_json, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   owner_id = excluded.owner_id,
		   owner_email = excluded.owner_email,
		   region = excluded.region,
		   host = excluded.host,
		   port = excluded.port,
		   base_dir = excluded.base_dir,
		   proxy = excluded.proxy,
		   restart_patterns_json = excluded.restart_patterns_json,
		   enabled = excluded.enabled,
		   updated_at = excluded.updated_at`,
		cfg.ID, cfg.OwnerID, cfg.OwnerEmail, cfg.Region, cfg.Host, cfg.Port,
		cfg.BaseDir, cfg.Proxy, string(patBytes), enabledInt, now, now,
	)
	if err == nil {
		_, _ = s.db.Exec(`INSERT OR REPLACE INTO app_meta (k, v) VALUES ('legacy_json_migrated', '1')`)
	}
	return err
}

func (s *Store) DeleteProcessConfig(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM processes WHERE id = ?`, id)
	if err == nil {
		_, _ = s.db.Exec(`INSERT OR REPLACE INTO app_meta (k, v) VALUES ('legacy_json_migrated', '1')`)
	}
	return err
}

func (s *Store) ListRelays() []RelaySource {
	rows, err := s.db.Query(
		`SELECT id, name, url, token, regions_json, enabled, created_at, updated_at FROM relay_sources ORDER BY created_at ASC`,
	)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []RelaySource
	for rows.Next() {
		var r RelaySource
		var regJSON string
		var enabledInt int
		if err := rows.Scan(&r.ID, &r.Name, &r.URL, &r.Token, &regJSON, &enabledInt, &r.CreatedAt, &r.UpdatedAt); err != nil {
			continue
		}
		var regs []string
		_ = json.Unmarshal([]byte(regJSON), &regs)
		r.Regions = NormalizeRegionsList(regs)
		r.Enabled = enabledInt != 0
		r.HasToken = r.Token != ""
		out = append(out, r)
	}
	return out
}

func (s *Store) GetRelay(id string) *RelaySource {
	for _, r := range s.ListRelays() {
		if r.ID == id {
			cp := r
			return &cp
		}
	}
	return nil
}

func (s *Store) UpsertRelay(id, name, rawURL, explicitToken string, hasExplicitToken bool, regions []string, enabled *bool) (*RelaySource, error) {
	baseURL, tok, err := ParseBridgeURL(rawURL, explicitToken)
	if err != nil {
		return nil, err
	}
	existing := s.GetRelay(id)
	now := time.Now().UnixMilli()
	finalID := ""
	if existing != nil {
		finalID = existing.ID
	} else {
		finalID = "relay-" + randomHex(4)
	}
	finalName := strings.TrimSpace(name)
	if finalName == "" && existing != nil {
		finalName = existing.Name
	}
	if finalName == "" {
		finalName = baseURL
	}
	finalTok := tok
	if finalTok == "" && !hasExplicitToken && existing != nil {
		finalTok = existing.Token
	}
	finalEnabled := true
	if enabled != nil {
		finalEnabled = *enabled
	} else if existing != nil {
		finalEnabled = existing.Enabled
	}
	finalRegions := NormalizeRegionsList(regions)
	regBytes, _ := json.Marshal(finalRegions)
	createdAt := now
	if existing != nil && existing.CreatedAt > 0 {
		createdAt = existing.CreatedAt
	}
	enabledInt := 0
	if finalEnabled {
		enabledInt = 1
	}

	s.mu.Lock()
	_, err = s.db.Exec(
		`INSERT OR REPLACE INTO relay_sources (id, name, url, token, regions_json, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		finalID, finalName, baseURL, finalTok, string(regBytes), enabledInt, createdAt, now,
	)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &RelaySource{
		ID:        finalID,
		Name:      finalName,
		URL:       baseURL,
		Token:     finalTok,
		HasToken:  finalTok != "",
		Regions:   finalRegions,
		Enabled:   finalEnabled,
		CreatedAt: createdAt,
		UpdatedAt: now,
	}, nil
}

func (s *Store) SetRelayEnabled(id string, enabled bool) error {
	v := 0
	if enabled {
		v = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE relay_sources SET enabled = ?, updated_at = ? WHERE id = ?`, v, time.Now().UnixMilli(), id)
	return err
}

func (s *Store) SetRelayRegions(id string, regions []string) error {
	regBytes, _ := json.Marshal(NormalizeRegionsList(regions))
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE relay_sources SET regions_json = ?, updated_at = ? WHERE id = ?`, string(regBytes), time.Now().UnixMilli(), id)
	return err
}

func (s *Store) DeleteRelay(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM relay_sources WHERE id = ?`, id)
	return err
}

func (s *Store) GetSourceMeta(id string) SourceMeta {
	def := SourceMeta{ID: id, Enabled: true, Weight: 1}
	var enabledInt int
	var weight sql.NullInt64
	var maxMin, maxConc, maxPlay sql.NullInt64
	err := s.db.QueryRow(
		`SELECT enabled, weight, max_per_minute, max_concurrency, max_playback_concurrency FROM source_meta WHERE id = ?`,
		id,
	).Scan(&enabledInt, &weight, &maxMin, &maxConc, &maxPlay)
	if err != nil {
		return def
	}
	def.Enabled = enabledInt != 0
	if weight.Valid {
		def.Weight = ClampWeight(int(weight.Int64))
	}
	if maxMin.Valid && maxMin.Int64 > 0 {
		v := int(maxMin.Int64)
		def.MaxPerMinute = &v
	}
	if maxConc.Valid && maxConc.Int64 > 0 {
		v := int(maxConc.Int64)
		def.MaxConcurrency = &v
	}
	if maxPlay.Valid && maxPlay.Int64 > 0 {
		v := int(maxPlay.Int64)
		def.MaxPlaybackConcurrency = &v
	}
	return def
}

func (s *Store) writeSourceMeta(m SourceMeta) error {
	enabledInt := 0
	if m.Enabled {
		enabledInt = 1
	}
	var maxMin, maxConc, maxPlay any
	if m.MaxPerMinute != nil && *m.MaxPerMinute > 0 {
		maxMin = *m.MaxPerMinute
	}
	if m.MaxConcurrency != nil && *m.MaxConcurrency > 0 {
		maxConc = *m.MaxConcurrency
	}
	if m.MaxPlaybackConcurrency != nil && *m.MaxPlaybackConcurrency > 0 {
		maxPlay = *m.MaxPlaybackConcurrency
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO source_meta (id, enabled, weight, max_per_minute, max_concurrency, max_playback_concurrency, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		m.ID, enabledInt, ClampWeight(m.Weight), maxMin, maxConc, maxPlay, time.Now().UnixMilli(),
	)
	return err
}

func (s *Store) SetSourceEnabled(id string, enabled bool) error {
	m := s.GetSourceMeta(id)
	m.Enabled = enabled
	return s.writeSourceMeta(m)
}

func (s *Store) SetSourceWeight(id string, weight int) (int, error) {
	m := s.GetSourceMeta(id)
	m.Weight = ClampWeight(weight)
	return m.Weight, s.writeSourceMeta(m)
}

func (s *Store) SetSourceLimits(id string, weight *int, maxMin *int, hasMaxMin bool, maxConc *int, hasMaxConc bool, maxPlay *int, hasMaxPlay bool) (SourceMeta, error) {
	m := s.GetSourceMeta(id)
	if weight != nil {
		m.Weight = ClampWeight(*weight)
	}
	if hasMaxMin {
		m.MaxPerMinute = maxMin
	}
	if hasMaxConc {
		m.MaxConcurrency = maxConc
	}
	if hasMaxPlay {
		m.MaxPlaybackConcurrency = maxPlay
	}
	return m, s.writeSourceMeta(m)
}

func (s *Store) DeleteSourceMeta(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM source_meta WHERE id = ?`, id)
	return err
}

func (s *Store) LoadRuntimeConfig() RuntimeConfig {
	s.cfgMu.RLock()
	if s.cfgCached != nil {
		cp := *s.cfgCached
		s.cfgMu.RUnlock()
		return cp
	}
	s.cfgMu.RUnlock()

	cfg := DefaultRuntimeConfig()
	var raw string
	err := s.db.QueryRow(`SELECT json FROM runtime_config WHERE id = 1`).Scan(&raw)
	if err == nil && raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	cfg = SanitizeRuntimeConfig(cfg)

	s.cfgMu.Lock()
	s.cfgCached = &cfg
	s.cfgMu.Unlock()
	return cfg
}

func (s *Store) SaveRuntimeConfig(cfg RuntimeConfig) (RuntimeConfig, error) {
	cfg = SanitizeRuntimeConfig(cfg)
	raw, err := json.Marshal(cfg)
	if err != nil {
		return cfg, err
	}
	s.mu.Lock()
	_, err = s.db.Exec(
		`INSERT OR REPLACE INTO runtime_config (id, json, updated_at) VALUES (1, ?, ?)`,
		string(raw), time.Now().UnixMilli(),
	)
	s.mu.Unlock()
	if err != nil {
		return cfg, err
	}
	s.cfgMu.Lock()
	s.cfgCached = &cfg
	s.cfgMu.Unlock()
	return cfg, nil
}

func (s *Store) BumpCacheEpoch() (RuntimeConfig, error) {
	cfg := s.LoadRuntimeConfig()
	cfg.CacheEpoch++
	return s.SaveRuntimeConfig(cfg)
}

func (s *Store) GetL2(key string, nowMs int64) *L2CacheHit {
	var status int
	var ct string
	var body []byte
	var keyFmt string
	var expiresAt int64

	err := s.db.QueryRow(
		`SELECT status, content_type, body, key_format, expires_at FROM l2_cache WHERE cache_key = ?`,
		key,
	).Scan(&status, &ct, &body, &keyFmt, &expiresAt)
	if err != nil {
		return nil
	}
	if expiresAt <= nowMs {
		s.mu.Lock()
		_, _ = s.db.Exec(`DELETE FROM l2_cache WHERE cache_key = ?`, key)
		s.mu.Unlock()
		return nil
	}
	s.mu.Lock()
	_, _ = s.db.Exec(`UPDATE l2_cache SET touched_at = ? WHERE cache_key = ?`, nowMs, key)
	s.mu.Unlock()

	rem := (expiresAt - nowMs) / 1000
	if rem < 1 {
		rem = 1
	}
	return &L2CacheHit{
		Status:       status,
		ContentType:  ct,
		Body:         body,
		KeyFormat:    keyFmt,
		RemainingSec: rem,
	}
}

func (s *Store) SetL2(key string, status int, contentType string, body []byte, keyFormat string, ttlSec int64, nowMs int64) {
	if ttlSec <= 0 {
		return
	}
	if contentType == "" {
		contentType = "application/json; charset=utf-8"
	}
	expiresAt := nowMs + ttlSec*1000
	s.mu.Lock()
	_, _ = s.db.Exec(
		`INSERT OR REPLACE INTO l2_cache (cache_key, status, content_type, body, key_format, expires_at, touched_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		key, status, contentType, body, keyFormat, expiresAt, nowMs,
	)
	s.mu.Unlock()
}

func (s *Store) SweepL2(nowMs int64, maxEntries int) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`DELETE FROM l2_cache WHERE expires_at <= ?`, nowMs)
	var deleted int64
	if err == nil {
		deleted, _ = res.RowsAffected()
	}
	if maxEntries > 0 {
		var total int64
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM l2_cache`).Scan(&total)
		if total > int64(maxEntries) {
			excess := total - int64(maxEntries)
			if excess < 256 {
				excess = 256
			}
			res2, err2 := s.db.Exec(
				`DELETE FROM l2_cache WHERE cache_key IN (SELECT cache_key FROM l2_cache ORDER BY touched_at ASC LIMIT ?)`,
				excess,
			)
			if err2 == nil {
				n, _ := res2.RowsAffected()
				deleted += n
			}
		}
	}
	return deleted
}

func (s *Store) ClearL2() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	var count int64
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM l2_cache`).Scan(&count)
	_, _ = s.db.Exec(`DELETE FROM l2_cache`)
	return count
}

func (s *Store) StatsL2(nowMs int64) (int64, int64) {
	var count, bytes int64
	_ = s.db.QueryRow(
		`SELECT COUNT(*), COALESCE(SUM(LENGTH(body)), 0) FROM l2_cache WHERE expires_at > ?`,
		nowMs,
	).Scan(&count, &bytes)
	return count, bytes
}

func (s *Store) GetCatalog(key string, nowMs int64) *CatalogCacheEntry {
	var avail, lyr int
	var exp int64
	err := s.db.QueryRow(
		`SELECT available, has_lyrics, expires_at FROM catalog_cache WHERE cache_key = ?`,
		key,
	).Scan(&avail, &lyr, &exp)
	if err != nil {
		return nil
	}
	if exp <= nowMs {
		s.mu.Lock()
		_, _ = s.db.Exec(`DELETE FROM catalog_cache WHERE cache_key = ?`, key)
		s.mu.Unlock()
		return nil
	}
	return &CatalogCacheEntry{Available: avail != 0, HasLyrics: lyr != 0}
}

func (s *Store) SetCatalog(key string, entry CatalogCacheEntry, ttlMs int64, nowMs int64) {
	if ttlMs <= 0 {
		return
	}
	av, ly := 0, 0
	if entry.Available {
		av = 1
	}
	if entry.HasLyrics {
		ly = 1
	}
	s.mu.Lock()
	_, _ = s.db.Exec(
		`INSERT OR REPLACE INTO catalog_cache (cache_key, available, has_lyrics, expires_at) VALUES (?, ?, ?, ?)`,
		key, av, ly, nowMs+ttlMs,
	)
	s.mu.Unlock()
}

func (s *Store) SweepCatalog(nowMs int64) {
	s.mu.Lock()
	_, _ = s.db.Exec(`DELETE FROM catalog_cache WHERE expires_at <= ?`, nowMs)
	s.mu.Unlock()
}

func (s *Store) ClearCatalog() {
	s.mu.Lock()
	_, _ = s.db.Exec(`DELETE FROM catalog_cache`)
	s.mu.Unlock()
}

func (s *Store) IncrementMetricBucket(granularity string, bucketTS int64, d MetricDelta) {
	s.mu.Lock()
	_, _ = s.db.Exec(
		`INSERT INTO metrics_buckets (
			granularity, bucket_ts, total, l1_hits, l2_hits, coalesced,
			origin_ok, origin_err, failovers, latency_sum_ms, latency_count,
			ep_key, ep_m3u8, ep_lyrics, ep_status, ep_token
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(granularity, bucket_ts) DO UPDATE SET
			total = total + excluded.total,
			l1_hits = l1_hits + excluded.l1_hits,
			l2_hits = l2_hits + excluded.l2_hits,
			coalesced = coalesced + excluded.coalesced,
			origin_ok = origin_ok + excluded.origin_ok,
			origin_err = origin_err + excluded.origin_err,
			failovers = failovers + excluded.failovers,
			latency_sum_ms = latency_sum_ms + excluded.latency_sum_ms,
			latency_count = latency_count + excluded.latency_count,
			ep_key = ep_key + excluded.ep_key,
			ep_m3u8 = ep_m3u8 + excluded.ep_m3u8,
			ep_lyrics = ep_lyrics + excluded.ep_lyrics,
			ep_status = ep_status + excluded.ep_status,
			ep_token = ep_token + excluded.ep_token`,
		granularity, bucketTS, d.Total, d.L1Hits, d.L2Hits, d.Coalesced,
		d.OriginOK, d.OriginErr, d.Failovers, d.LatencySumMs, d.LatencyCount,
		d.EPKey, d.EPM3U8, d.EPLyrics, d.EPStatus, d.EPToken,
	)
	s.mu.Unlock()
}

func (s *Store) RecordSourceMetric(sourceID string, ok bool, failoverRescue bool, latencyMs int64, nowMs int64) {
	if latencyMs < 0 {
		latencyMs = 0
	}
	okInc, failInc, rescueInc := 0, 0, 0
	if ok {
		okInc = 1
		if failoverRescue {
			rescueInc = 1
		}
	} else {
		failInc = 1
	}
	s.mu.Lock()
	_, _ = s.db.Exec(
		`INSERT INTO source_metrics (source_id, requests, ok_count, fail_count, failover_rescues, latency_sum_ms, latency_count, updated_at)
		 VALUES (?, 1, ?, ?, ?, ?, 1, ?)
		 ON CONFLICT(source_id) DO UPDATE SET
			requests = requests + 1,
			ok_count = ok_count + excluded.ok_count,
			fail_count = fail_count + excluded.fail_count,
			failover_rescues = failover_rescues + excluded.failover_rescues,
			latency_sum_ms = latency_sum_ms + excluded.latency_sum_ms,
			latency_count = latency_count + 1,
			updated_at = excluded.updated_at`,
		sourceID, okInc, failInc, rescueInc, latencyMs, nowMs,
	)
	s.mu.Unlock()
}

func (s *Store) DeleteSourceMetric(sourceID string) {
	s.mu.Lock()
	_, _ = s.db.Exec(`DELETE FROM source_metrics WHERE source_id = ?`, sourceID)
	s.mu.Unlock()
}

func (s *Store) SweepMetrics(minCutMs, hourCutMs int64) {
	s.mu.Lock()
	_, _ = s.db.Exec(`DELETE FROM metrics_buckets WHERE granularity = 'm' AND bucket_ts < ?`, minCutMs)
	_, _ = s.db.Exec(`DELETE FROM metrics_buckets WHERE granularity = 'h' AND bucket_ts < ?`, hourCutMs)
	s.mu.Unlock()
}

type rawBucketRow struct {
	bucketTS int64
	MetricDelta
}

func (s *Store) readMetricBuckets(granularity string, minTS int64) []rawBucketRow {
	rows, err := s.db.Query(
		`SELECT bucket_ts, total, l1_hits, l2_hits, coalesced, origin_ok, origin_err,
		        failovers, latency_sum_ms, latency_count, ep_key, ep_m3u8, ep_lyrics, ep_status, ep_token
		 FROM metrics_buckets WHERE granularity = ? AND bucket_ts >= ? ORDER BY bucket_ts ASC`,
		granularity, minTS,
	)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []rawBucketRow
	for rows.Next() {
		var r rawBucketRow
		if err := rows.Scan(
			&r.bucketTS, &r.Total, &r.L1Hits, &r.L2Hits, &r.Coalesced,
			&r.OriginOK, &r.OriginErr, &r.Failovers, &r.LatencySumMs, &r.LatencyCount,
			&r.EPKey, &r.EPM3U8, &r.EPLyrics, &r.EPStatus, &r.EPToken,
		); err != nil {
			continue
		}
		out = append(out, r)
	}
	return out
}

func (s *Store) readSourceMetrics() []SourceTrafficStat {
	rows, err := s.db.Query(
		`SELECT source_id, requests, ok_count, fail_count, failover_rescues, latency_sum_ms, latency_count FROM source_metrics`,
	)
	if err != nil {
		return nil
	}
	defer rows.Close()

	type tmp struct {
		stat SourceTrafficStat
	}
	var list []tmp
	var totalReqs int64
	for rows.Next() {
		var st SourceTrafficStat
		var latSum, latCnt int64
		if err := rows.Scan(&st.SourceID, &st.Requests, &st.OKCount, &st.FailCount, &st.FailoverRescues, &latSum, &latCnt); err != nil {
			continue
		}
		if latCnt > 0 {
			avg := latSum / latCnt
			st.AvgLatencyMs = &avg
		}
		totalReqs += st.Requests
		list = append(list, tmp{stat: st})
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].stat.Requests > list[j].stat.Requests
	})
	out := make([]SourceTrafficStat, 0, len(list))
	for _, item := range list {
		if totalReqs > 0 {
			item.stat.SharePct = float64(item.stat.Requests*1000/totalReqs) / 10.0
		}
		out = append(out, item.stat)
	}
	return out
}

func (s *Store) IncrementalVacuum(pages int) {
	if pages <= 0 {
		pages = 128
	}
	s.mu.Lock()
	_, _ = s.db.Exec(fmt.Sprintf("PRAGMA incremental_vacuum(%d)", pages))
	s.mu.Unlock()
}