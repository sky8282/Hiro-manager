package main

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	MaxRawLogBytes        = 128 * 1024
	MaxRapidCrashes       = 5
	RapidCrashWindow      = 15 * time.Second
	MaxInFlightPerBackend = 1
	MaxRegionQueueSize    = 512

	PrefetchKeyURI = "skd://itunes.apple.com/P000000000/s1/e1"
	PrefetchAdamID = "0"
	PrefetchKeyHex = "32b8ade1769e26b1ffb8986352793fc6"
	PrefetchIVHex  = "01fd9a7b55fb7021ec2a7421e38a21f7"
)

type ProcessState string

const (
	StateLoggingIn ProcessState = "LOGGING_IN"
	StateStarting  ProcessState = "STARTING"
	StateRunning   ProcessState = "RUNNING"
	StateStopping  ProcessState = "STOPPING"
	StateStopped   ProcessState = "STOPPED"
	StateFailed    ProcessState = "FAILED"
	StateExpired   ProcessState = "EXPIRED"
	StateRemoved   ProcessState = "REMOVED"
)

type KeyFormat string

const (
	KeyFormatCBCS      KeyFormat = "cbcs"
	KeyFormatAES128CBC KeyFormat = "aes128cbc"
	KeyFormatX86       KeyFormat = "x86"
)

type SourceKind string

const (
	SourceKindLocal SourceKind = "local"
	SourceKindRelay SourceKind = "relay"
)

type RoutingStrategy string

const (
	RoutingRoundRobin RoutingStrategy = "round-robin"
	RoutingFailover   RoutingStrategy = "failover"
)

type SourceHealthStatus string

const (
	HealthHealthy  SourceHealthStatus = "healthy"
	HealthCooldown SourceHealthStatus = "cooldown"
	HealthDegraded SourceHealthStatus = "degraded"
)

type RouteKind string

const (
	RouteStatus      RouteKind = "status"
	RouteM3U8        RouteKind = "m3u8"
	RouteKey         RouteKind = "key"
	RoutePrefetchKey RouteKind = "prefetch-key"
	RouteLyrics      RouteKind = "lyrics"
	RouteToken       RouteKind = "token"
	RouteLicense     RouteKind = "license"
	RouteWebPlayback RouteKind = "webplayback"
)

type UserRole string

const (
	RoleAdmin UserRole = "admin"
	RoleUser  UserRole = "user"
)

type ServerConfig struct {
	WebListen          string `yaml:"web_listen"`
	AdminPassword      string `yaml:"admin_password"`
	CookieSecret       string `yaml:"cookie_secret"`
	DBPath             string `yaml:"db_path"`
	PublicLogin        *bool  `yaml:"public_login"`
	MaxProcesses       int    `yaml:"max_processes"`
	MaxAccountsPerUser int    `yaml:"max_accounts_per_user"`
	PortMin            int    `yaml:"port_min"`
	PortMax            int    `yaml:"port_max"`
	AllowedOrigins     string `yaml:"allowed_origins"`
	EnforceOrigin      *bool  `yaml:"enforce_origin"`
	RequireCompatKey   bool   `yaml:"require_compat_key"`
}

type WrapperConfig struct {
	PythonBin       string   `yaml:"python_bin"`
	Path            string   `yaml:"path"`
	StateFile       string   `yaml:"state_file"`
	RestartPatterns []string `yaml:"restart_patterns"`
}

type RegionConfig struct {
	ListenPort string `yaml:"listen-port"`
}

type AppConfig struct {
	Server  ServerConfig
	Wrapper WrapperConfig
	Regions map[string]RegionConfig
}

type UserRecord struct {
	ID           string   `json:"id"`
	Email        string   `json:"email"`
	PasswordHash string   `json:"-"`
	Role         UserRole `json:"role"`
	CompatKey    string   `json:"compatKey"`
	CreatedAt    int64    `json:"createdAt"`
	UpdatedAt    int64    `json:"updatedAt"`
}

type AuthSession struct {
	UserID string   `json:"userId"`
	Email  string   `json:"email"`
	Role   UserRole `json:"role"`
	Exp    int64    `json:"exp"`
	Method string   `json:"method"`
}

type SourceLimits struct {
	MaxPerMinute           *int `json:"maxPerMinute"`
	MaxConcurrency         *int `json:"maxConcurrency"`
	MaxPlaybackConcurrency *int `json:"maxPlaybackConcurrency,omitempty"`
}

type SourceHealthView struct {
	Status              SourceHealthStatus `json:"status"`
	InFlight            int64              `json:"inFlight"`
	RPMUsed             int                `json:"rpmUsed"`
	OKCount             int64              `json:"okCount"`
	FailCount           int64              `json:"failCount"`
	ConsecutiveFailures int64              `json:"consecutiveFailures"`
	CooldownRemainingMs int64              `json:"cooldownRemainingMs"`
	LastLatencyMs       *int64             `json:"lastLatencyMs"`
	LastError           string             `json:"lastError"`
}

type ProcessConfig struct {
	ID              string   `json:"id"`
	OwnerID         string   `json:"ownerId,omitempty"`
	OwnerEmail      string   `json:"ownerEmail,omitempty"`
	Region          string   `json:"region"`
	Host            string   `json:"host"`
	Port            string   `json:"port"`
	BaseDir         string   `json:"baseDir"`
	Proxy           string   `json:"proxy"`
	RestartPatterns []string `json:"restartPatterns,omitempty"`
	Enabled         bool     `json:"enabled"`
}

type ProcessSnapshot struct {
	ID              string           `json:"id"`
	OwnerID         string           `json:"ownerId,omitempty"`
	OwnerEmail      string           `json:"ownerEmail,omitempty"`
	Region          string           `json:"region"`
	Host            string           `json:"host"`
	Port            string           `json:"port"`
	BaseDir         string           `json:"baseDir"`
	Proxy           string           `json:"proxy"`
	RestartPatterns []string         `json:"restartPatterns"`
	State           ProcessState     `json:"state"`
	PID             int              `json:"pid"`
	StartTime       time.Time        `json:"startTime"`
	NetSpeed        string           `json:"netSpeed"`
	ActiveConn      int64            `json:"activeConn"`
	TotalRequests   uint64           `json:"totalRequests"`
	Enabled         bool             `json:"enabled"`
	IsDefault       bool             `json:"isDefault"`
	Weight          int              `json:"weight"`
	Limits          SourceLimits     `json:"limits"`
	Health          SourceHealthView `json:"health"`
}

type RelaySource struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	URL       string   `json:"url"`
	Token     string   `json:"token,omitempty"`
	HasToken  bool     `json:"hasToken"`
	Regions   []string `json:"regions"`
	Enabled   bool     `json:"enabled"`
	CreatedAt int64    `json:"createdAt"`
	UpdatedAt int64    `json:"updatedAt"`
}

type SourceMeta struct {
	ID                     string `json:"id"`
	Enabled                bool   `json:"enabled"`
	Weight                 int    `json:"weight"`
	MaxPerMinute           *int   `json:"maxPerMinute"`
	MaxConcurrency         *int   `json:"maxConcurrency"`
	MaxPlaybackConcurrency *int   `json:"maxPlaybackConcurrency"`
}

type UnifiedSource struct {
	ID         string           `json:"id"`
	Kind       SourceKind       `json:"kind"`
	Name       string           `json:"name"`
	OwnerID    string           `json:"ownerId,omitempty"`
	OwnerEmail string           `json:"ownerEmail,omitempty"`
	Regions    []string         `json:"regions"`
	Enabled    bool             `json:"enabled"`
	IsDefault  bool             `json:"isDefault"`
	URL        string           `json:"url,omitempty"`
	HasToken   bool             `json:"hasToken,omitempty"`
	Token      string           `json:"-"`
	Weight     int              `json:"weight"`
	Limits     SourceLimits     `json:"limits"`
	Health     SourceHealthView `json:"health"`
	State      ProcessState     `json:"state,omitempty"`
	Process    *ManagedProcess  `json:"-"`
}

type OutputCapabilities struct {
	CBCS             bool        `json:"cbcs"`
	AES128CBC        bool        `json:"aes128cbc"`
	X86              bool        `json:"x86"`
	DefaultKeyFormat KeyFormat   `json:"defaultKeyFormat"`
	KeyFormats       []KeyFormat `json:"keyFormats"`
}

type RateLimitsConfig struct {
	IPPerMinute       int `json:"ipPerMinute"`
	IPPerDay          int `json:"ipPerDay"`
	IPConcurrency     int `json:"ipConcurrency"`
	GlobalConcurrency int `json:"globalConcurrency"`
	GlobalPerMinute   int `json:"globalPerMinute"`
}

type RuntimeConfig struct {
	RoutingStrategy   RoutingStrategy `json:"routingStrategy"`
	DefaultSourceID   string          `json:"defaultSourceId"`
	OutputCBCS        bool            `json:"outputCbcs"`
	OutputAES128CBC   bool            `json:"outputAes128Cbc"`
	OutputX86         bool            `json:"outputX86Whitebox"`
	DefaultKeyFormat  KeyFormat       `json:"defaultKeyFormat"`
	AllowedOrigins    string          `json:"allowedOrigins"`
	EnforceOrigin     *bool           `json:"enforceOrigin"`
	M3U8CacheSec      int             `json:"m3u8CacheSec"`
	IPPerMinute       *int            `json:"ipPerMinute"`
	IPPerDay          *int            `json:"ipPerDay"`
	IPConcurrency     *int            `json:"ipConcurrency"`
	GlobalConcurrency *int            `json:"globalConcurrency"`
	GlobalPerMinute   *int            `json:"globalPerMinute"`
	CacheEpoch        int64           `json:"cacheEpoch"`
}

type EffectiveConfig struct {
	RoutingStrategy  RoutingStrategy    `json:"routingStrategy"`
	DefaultSourceID  string             `json:"defaultSourceId"`
	Output           OutputCapabilities `json:"output"`
	CacheEpoch       int64              `json:"cacheEpoch"`
	AllowedOrigins   string             `json:"allowedOrigins"`
	EnforceOrigin    bool               `json:"enforceOrigin"`
	RequireCompatKey bool               `json:"requireCompatKey"`
	M3U8CacheSec     int                `json:"m3u8CacheSec"`
	Limits           RateLimitsConfig   `json:"limits"`
	Stored           RuntimeConfig      `json:"stored"`
}

type RelayResult struct {
	Status      int
	ContentType string
	Body        []byte
	Headers     map[string]string
}

type SystemStats struct {
	OSInfo      string  `json:"os_info"`
	CPUUsage    float64 `json:"cpu"`
	MemUsage    float64 `json:"mem"`
	NetDownRate float64 `json:"net_down"`
	NetUpRate   float64 `json:"net_up"`
}

type TelemetryRange string

const (
	Range1H  TelemetryRange = "1h"
	Range24H TelemetryRange = "24h"
	Range7D  TelemetryRange = "7d"
)

type TelemetryBucketPoint struct {
	TS           int64  `json:"ts"`
	Label        string `json:"label"`
	Total        int64  `json:"total"`
	L1Hits       int64  `json:"l1Hits"`
	L2Hits       int64  `json:"l2Hits"`
	Coalesced    int64  `json:"coalesced"`
	OriginOK     int64  `json:"originOk"`
	OriginErr    int64  `json:"originErr"`
	Failovers    int64  `json:"failovers"`
	HitRate      float64 `json:"hitRate"`
	AvgLatencyMs *int64 `json:"avgLatencyMs"`
}

type EndpointBreakdown struct {
	Key    int64 `json:"key"`
	M3U8   int64 `json:"m3u8"`
	Lyrics int64 `json:"lyrics"`
	Status int64 `json:"status"`
	Token  int64 `json:"token"`
}

type SourceTrafficStat struct {
	SourceID        string  `json:"sourceId"`
	Requests        int64   `json:"requests"`
	OKCount         int64   `json:"okCount"`
	FailCount       int64   `json:"failCount"`
	FailoverRescues int64   `json:"failoverRescues"`
	AvgLatencyMs    *int64  `json:"avgLatencyMs"`
	SharePct        float64 `json:"sharePct"`
}

type TelemetrySummary struct {
	Range         TelemetryRange         `json:"range"`
	TotalRequests int64                  `json:"totalRequests"`
	L1Hits        int64                  `json:"l1Hits"`
	L2Hits        int64                  `json:"l2Hits"`
	Coalesced     int64                  `json:"coalesced"`
	OriginOK      int64                  `json:"originOk"`
	OriginErr     int64                  `json:"originErr"`
	Failovers     int64                  `json:"failovers"`
	CacheHits     int64                  `json:"cacheHits"`
	HitRate       float64                `json:"hitRate"`
	AvgLatencyMs  *int64                 `json:"avgLatencyMs"`
	Endpoints     EndpointBreakdown      `json:"endpoints"`
	Series        []TelemetryBucketPoint `json:"series"`
	Sources       []SourceTrafficStat    `json:"sources"`
}

type CacheStats struct {
	MemoryEntries    int   `json:"memoryEntries"`
	SQLiteEntries    int64 `json:"sqliteEntries"`
	SQLiteBytes      int64 `json:"sqliteBytes"`
	MaxMemoryEntries int   `json:"maxMemoryEntries"`
	MaxSQLiteEntries int   `json:"maxSqliteEntries"`
}

var (
	regionCodeRe = regexp.MustCompile(`^[a-z]{2,3}$`)
	adamIDRe     = regexp.MustCompile(`^[0-9]{1,20}$`)
	langTagRe    = regexp.MustCompile(`^[0-9A-Za-z-]{1,35}$`)
	instanceRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
)

func DefaultRuntimeConfig() RuntimeConfig {
	return RuntimeConfig{
		RoutingStrategy:  RoutingRoundRobin,
		DefaultSourceID:  "",
		OutputCBCS:       true,
		OutputAES128CBC:  true,
		OutputX86:        true,
		DefaultKeyFormat: KeyFormatAES128CBC,
		AllowedOrigins:   "",
		EnforceOrigin:    nil,
		M3U8CacheSec:     900,
		CacheEpoch:       1,
	}
}

func SanitizeRuntimeConfig(cfg RuntimeConfig) RuntimeConfig {
	if !cfg.OutputCBCS && !cfg.OutputAES128CBC && !cfg.OutputX86 {
		cfg.OutputAES128CBC = true
	}
	if cfg.RoutingStrategy != RoutingFailover {
		cfg.RoutingStrategy = RoutingRoundRobin
	}
	switch cfg.DefaultKeyFormat {
	case KeyFormatCBCS, KeyFormatAES128CBC, KeyFormatX86:
	default:
		cfg.DefaultKeyFormat = KeyFormatAES128CBC
	}
	if cfg.M3U8CacheSec < 0 {
		cfg.M3U8CacheSec = 0
	}
	if cfg.M3U8CacheSec > 86400 {
		cfg.M3U8CacheSec = 86400
	}
	if cfg.CacheEpoch < 1 {
		cfg.CacheEpoch = 1
	}
	cfg.DefaultSourceID = strings.TrimSpace(cfg.DefaultSourceID)
	cfg.AllowedOrigins = strings.TrimSpace(cfg.AllowedOrigins)
	return cfg
}

func EnabledKeyFormats(cfg RuntimeConfig) []KeyFormat {
	out := make([]KeyFormat, 0, 3)
	if cfg.OutputAES128CBC {
		out = append(out, KeyFormatAES128CBC)
	}
	if cfg.OutputX86 {
		out = append(out, KeyFormatX86)
	}
	if cfg.OutputCBCS {
		out = append(out, KeyFormatCBCS)
	}
	if len(out) == 0 {
		out = append(out, KeyFormatAES128CBC)
	}
	return out
}

func ResolveEffectiveConfig(app ServerConfig, stored RuntimeConfig) EffectiveConfig {
	cfg := SanitizeRuntimeConfig(stored)
	allowedOrigins := cfg.AllowedOrigins
	if allowedOrigins == "" {
		allowedOrigins = strings.TrimSpace(app.AllowedOrigins)
	}
	enforceOrigin := false
	if cfg.EnforceOrigin != nil {
		enforceOrigin = *cfg.EnforceOrigin
	} else if app.EnforceOrigin != nil {
		enforceOrigin = *app.EnforceOrigin
	}

	pickInt := func(p *int, def int) int {
		if p != nil && *p > 0 {
			return *p
		}
		return def
	}

	return EffectiveConfig{
		RoutingStrategy: cfg.RoutingStrategy,
		DefaultSourceID: cfg.DefaultSourceID,
		Output: OutputCapabilities{
			CBCS:             cfg.OutputCBCS,
			AES128CBC:        cfg.OutputAES128CBC,
			X86:              cfg.OutputX86,
			DefaultKeyFormat: cfg.DefaultKeyFormat,
			KeyFormats:       EnabledKeyFormats(cfg),
		},
		CacheEpoch:       cfg.CacheEpoch,
		AllowedOrigins:   allowedOrigins,
		EnforceOrigin:    enforceOrigin,
		RequireCompatKey: app.RequireCompatKey,
		M3U8CacheSec:     cfg.M3U8CacheSec,
		Limits: RateLimitsConfig{
			IPPerMinute:       pickInt(cfg.IPPerMinute, 120),
			IPPerDay:          pickInt(cfg.IPPerDay, 5000),
			IPConcurrency:     pickInt(cfg.IPConcurrency, 8),
			GlobalConcurrency: pickInt(cfg.GlobalConcurrency, 32),
			GlobalPerMinute:   pickInt(cfg.GlobalPerMinute, 1200),
		},
		Stored: cfg,
	}
}

func ResolveTargetKeyFormat(requested string, out OutputCapabilities, fallback KeyFormat) (KeyFormat, int, string) {
	req := strings.ToLower(strings.TrimSpace(requested))
	switch req {
	case "":
		if fallback != "" && isKeyFormatEnabled(fallback, out) {
			return fallback, 200, ""
		}
		if isKeyFormatEnabled(out.DefaultKeyFormat, out) {
			return out.DefaultKeyFormat, 200, ""
		}
		if len(out.KeyFormats) > 0 {
			return out.KeyFormats[0], 200, ""
		}
		return KeyFormatAES128CBC, 200, ""
	case "cbcs", "hex":
		if !out.CBCS {
			return "", 400, "cbcs key format is disabled"
		}
		return KeyFormatCBCS, 200, ""
	case "aes128cbc", "compact":
		if !out.AES128CBC {
			return "", 400, "aes128cbc key format is disabled"
		}
		return KeyFormatAES128CBC, 200, ""
	case "x86", "x86_64", "amd64":
		if !out.X86 {
			return "", 400, "x86 white-box key format is disabled"
		}
		return KeyFormatX86, 200, ""
	default:
		return "", 400, "unsupported key format"
	}
}

func isKeyFormatEnabled(f KeyFormat, out OutputCapabilities) bool {
	switch f {
	case KeyFormatCBCS:
		return out.CBCS
	case KeyFormatAES128CBC:
		return out.AES128CBC
	case KeyFormatX86:
		return out.X86
	default:
		return false
	}
}

func NormalizeRegionsList(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		for _, part := range strings.FieldsFunc(item, func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\t' }) {
			c := strings.ToLower(strings.TrimSpace(part))
			if !regionCodeRe.MatchString(c) {
				continue
			}
			if _, ok := seen[c]; ok {
				continue
			}
			seen[c] = struct{}{}
			out = append(out, c)
		}
	}
	return out
}

func ClampWeight(w int) int {
	if w < 1 {
		return 1
	}
	if w > 100 {
		return 100
	}
	return w
}

func NormalizePort(portStr string) (string, error) {
	p := strings.TrimSpace(portStr)
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("invalid port: %s", portStr)
	}
	return strconv.Itoa(n), nil
}

func ParseBridgeURL(rawURL string, explicitToken string) (string, string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(rawURL), "/")
	if trimmed == "" {
		return "", "", fmt.Errorf("empty upstream url")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("invalid upstream url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return "", "", fmt.Errorf("upstream url must be http or https")
	}
	embedded := ""
	if u.User != nil {
		if p, ok := u.User.Password(); ok && p != "" {
			embedded = strings.TrimSpace(p)
		}
		if embedded == "" {
			embedded = strings.TrimSpace(u.User.Username())
		}
		u.User = nil
	}
	tok := strings.TrimSpace(explicitToken)
	if tok == "" {
		tok = embedded
	}
	return strings.TrimRight(u.String(), "/"), tok, nil
}

func NormalizeClientKey(rawIP string) string {
	ipStr := strings.TrimSpace(rawIP)
	if ipStr == "" {
		return "unknown"
	}
	if h, _, err := net.SplitHostPort(ipStr); err == nil {
		ipStr = h
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return strings.ToLower(ipStr)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	v6 := ip.To16()
	if v6 == nil {
		return strings.ToLower(ipStr)
	}
	masked := make(net.IP, net.IPv6len)
	copy(masked[:6], v6[:6])
	return masked.String() + "/48"
}

var storefrontRegionMap = map[string]string{
	"143441": "us",
	"143442": "fr",
	"143443": "de",
	"143444": "gb",
	"143445": "at",
	"143446": "be",
	"143447": "fi",
	"143448": "gr",
	"143449": "ie",
	"143450": "it",
	"143451": "lu",
	"143452": "nl",
	"143453": "pt",
	"143454": "es",
	"143455": "ca",
	"143456": "se",
	"143457": "no",
	"143458": "dk",
	"143459": "ch",
	"143460": "au",
	"143461": "nz",
	"143462": "jp",
	"143463": "hk",
	"143464": "sg",
	"143465": "cn",
	"143466": "kr",
	"143467": "in",
	"143468": "mx",
	"143469": "ru",
	"143470": "tw",
	"143471": "vn",
	"143472": "za",
	"143473": "my",
	"143474": "ph",
	"143475": "th",
	"143476": "id",
	"143478": "pl",
	"143479": "sa",
	"143480": "tr",
	"143481": "ae",
	"143482": "hu",
	"143483": "cl",
	"143487": "ro",
	"143489": "cz",
	"143491": "il",
	"143492": "ua",
	"143497": "sk",
	"143501": "co",
	"143503": "br",
	"143505": "ar",
	"143515": "mo",
	"143561": "ng",
}

func StorefrontToRegion(storefront string, fallback string) string {
	clean := strings.TrimSpace(storefront)
	if clean != "" {
		low := strings.ToLower(clean)
		if regionCodeRe.MatchString(low) {
			return low
		}
		if idx := strings.IndexAny(clean, "-, "); idx > 0 {
			clean = clean[:idx]
		}
		if code, ok := storefrontRegionMap[clean]; ok {
			return code
		}
	}
	fb := strings.ToLower(strings.TrimSpace(fallback))
	if regionCodeRe.MatchString(fb) {
		return fb
	}
	return "us"
}