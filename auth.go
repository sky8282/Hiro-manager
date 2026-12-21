package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const (
	AdminCookieName = "hiro_manager_session"
	SessionTTLSec   = 24 * 3600
)

type AuthService struct {
	store         *Store
	adminPassword string
	cookieSecret  []byte
	publicLogin   bool
}

func NewAuthService(store *Store, cfg ServerConfig) *AuthService {
	adminPass := strings.TrimSpace(cfg.AdminPassword)
	secretStr := strings.TrimSpace(cfg.CookieSecret)
	if secretStr == "" {
		if adminPass != "" {
			sum := sha256.Sum256([]byte("hiro-cookie-key:" + adminPass))
			secretStr = base64.RawURLEncoding.EncodeToString(sum[:])
		} else {
			secretStr = randomHex(32)
		}
	}
	pub := true
	if cfg.PublicLogin != nil {
		pub = *cfg.PublicLogin
	}
	return &AuthService{
		store:         store,
		adminPassword: adminPass,
		cookieSecret:  []byte(secretStr),
		publicLogin:   pub,
	}
}

func (a *AuthService) IsEnabled() bool {
	return a.adminPassword != ""
}

func (a *AuthService) PublicLoginEnabled() bool {
	return a.publicLogin
}

func ConstantTimeEqualStrings(x, y string) bool {
	dx := sha256.Sum256([]byte(x))
	dy := sha256.Sum256([]byte(y))
	return subtle.ConstantTimeCompare(dx[:], dy[:]) == 1
}

func HashPassword(plain string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func VerifyPasswordHash(hash, plain string) bool {
	if hash == "" || plain == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

func (a *AuthService) VerifyAdminPassword(candidate string) bool {
	if a.adminPassword == "" || candidate == "" {
		return false
	}
	return ConstantTimeEqualStrings(candidate, a.adminPassword)
}

func (a *AuthService) AuthenticateLogin(email, password string) (*AuthSession, error) {
	if !a.IsEnabled() {
		return nil, errors.New("admin password not configured")
	}
	cleanEmail := strings.ToLower(strings.TrimSpace(email))
	if cleanEmail == "" || cleanEmail == "admin" {
		if !a.VerifyAdminPassword(password) {
			return nil, errors.New("invalid credentials")
		}
		return &AuthSession{
			UserID: "admin",
			Email:  "admin",
			Role:   RoleAdmin,
			Exp:    time.Now().Unix() + SessionTTLSec,
			Method: "cookie",
		}, nil
	}

	user, err := a.store.GetUserByEmail(cleanEmail)
	if err != nil || user == nil {
		return nil, errors.New("invalid credentials")
	}
	if !VerifyPasswordHash(user.PasswordHash, password) {
		return nil, errors.New("invalid credentials")
	}
	return &AuthSession{
		UserID: user.ID,
		Email:  user.Email,
		Role:   user.Role,
		Exp:    time.Now().Unix() + SessionTTLSec,
		Method: "cookie",
	}, nil
}

func (a *AuthService) hmacSign(payload string) string {
	mac := hmac.New(sha256.New, a.cookieSecret)
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (a *AuthService) IssueCookie(r *http.Request, sess AuthSession) *http.Cookie {
	if sess.Exp <= 0 {
		sess.Exp = time.Now().Unix() + SessionTTLSec
	}
	raw, _ := json.Marshal(struct {
		V int      `json:"v"`
		U string   `json:"u"`
		E string   `json:"e"`
		R UserRole `json:"r"`
		X int64    `json:"x"`
	}{
		V: 1,
		U: sess.UserID,
		E: sess.Email,
		R: sess.Role,
		X: sess.Exp,
	})
	payload := base64.RawURLEncoding.EncodeToString(raw)
	token := payload + "." + a.hmacSign(payload)
	return &http.Cookie{
		Name:     AdminCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   SessionTTLSec,
		Secure:   isHTTPSRequest(r),
	}
}

func (a *AuthService) ClearCookie(r *http.Request) *http.Cookie {
	return &http.Cookie{
		Name:     AdminCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Secure:   isHTTPSRequest(r),
	}
}

func requestOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (a *AuthService) CheckSameOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		if !strings.EqualFold(u.Host, r.Host) {
			return false
		}
	}
	fetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if fetchSite != "" && fetchSite != "same-origin" && fetchSite != "none" {
		return false
	}
	return true
}

func (a *AuthService) CheckAuth(r *http.Request) (*AuthSession, int, string) {
	if !a.IsEnabled() {
		return nil, http.StatusServiceUnavailable, "admin panel disabled: configure server.admin_password first"
	}

	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		tok := strings.TrimSpace(authz[7:])
		if a.VerifyAdminPassword(tok) {
			return &AuthSession{
				UserID: "admin",
				Email:  "admin",
				Role:   RoleAdmin,
				Exp:    time.Now().Unix() + SessionTTLSec,
				Method: "bearer",
			}, http.StatusOK, ""
		}
		return nil, http.StatusUnauthorized, "invalid bearer token"
	}

	cookie, err := r.Cookie(AdminCookieName)
	if err != nil || cookie.Value == "" {
		return nil, http.StatusUnauthorized, "sign-in required"
	}
	dot := strings.IndexByte(cookie.Value, '.')
	if dot <= 0 {
		return nil, http.StatusUnauthorized, "malformed session"
	}
	payloadB64 := cookie.Value[:dot]
	sigB64 := cookie.Value[dot+1:]
	if !ConstantTimeEqualStrings(sigB64, a.hmacSign(payloadB64)) {
		return nil, http.StatusUnauthorized, "invalid session"
	}

	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, http.StatusUnauthorized, "corrupted session"
	}
	var payload struct {
		V int      `json:"v"`
		U string   `json:"u"`
		E string   `json:"e"`
		R UserRole `json:"r"`
		X int64    `json:"x"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, http.StatusUnauthorized, "corrupted session"
	}
	if payload.X <= time.Now().Unix() {
		return nil, http.StatusUnauthorized, "session expired"
	}

	method := strings.ToUpper(r.Method)
	isMutating := method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
	if isMutating && !a.CheckSameOrigin(r) {
		return nil, http.StatusForbidden, "cross-origin request rejected"
	}

	return &AuthSession{
		UserID: payload.U,
		Email:  payload.E,
		Role:   payload.R,
		Exp:    payload.X,
		Method: "cookie",
	}, http.StatusOK, ""
}

func (a *AuthService) IsAdmin(sess *AuthSession) bool {
	return sess != nil && sess.Role == RoleAdmin
}

func (a *AuthService) CanManageProcess(sess *AuthSession, ownerID string) bool {
	if sess == nil {
		return false
	}
	if sess.Role == RoleAdmin {
		return true
	}
	return ownerID != "" && sess.UserID == ownerID
}

func (a *AuthService) CheckCompatKey(rawKey string, hasActiveAccount func(ownerID string) bool) (*UserRecord, bool) {
	key := strings.TrimSpace(rawKey)
	if key == "" {
		return nil, false
	}
	if a.VerifyAdminPassword(key) {
		return &UserRecord{ID: "admin", Email: "admin", Role: RoleAdmin, CompatKey: key}, true
	}
	u, err := a.store.GetUserByCompatKey(key)
	if err != nil || u == nil {
		return nil, false
	}
	if u.Role == RoleAdmin {
		return u, true
	}
	if hasActiveAccount != nil && !hasActiveAccount(u.ID) {
		return u, false
	}
	return u, true
}

func NormalizeAllowedOrigins(raw string) string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	})
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, item := range parts {
		t := strings.TrimRight(strings.TrimSpace(item), "/")
		if t == "" {
			continue
		}
		if t == "*" {
			return "*"
		}
		u, err := url.Parse(t)
		if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			origin := u.Scheme + "://" + u.Host
			if _, ok := seen[origin]; !ok {
				seen[origin] = struct{}{}
				out = append(out, origin)
			}
		}
	}
	return strings.Join(out, ",")
}

func ParseAllowedOrigins(raw string) map[string]struct{} {
	out := make(map[string]struct{})
	norm := NormalizeAllowedOrigins(raw)
	if norm == "" {
		return out
	}
	for _, item := range strings.Split(norm, ",") {
		if item != "" {
			out[item] = struct{}{}
		}
	}
	return out
}

func CheckPublicCORS(r *http.Request, eff EffectiveConfig) (bool, int, string, string) {
	allowed := ParseAllowedOrigins(eff.AllowedOrigins)
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		if _, wildcard := allowed["*"]; wildcard {
			return true, http.StatusOK, "", origin
		}
		if _, ok := allowed[origin]; !ok {
			if !eff.EnforceOrigin && len(allowed) == 0 {
				return true, http.StatusOK, "", origin
			}
			return false, http.StatusForbidden, "origin not allowed", ""
		}
		return true, http.StatusOK, "", origin
	}
	if eff.EnforceOrigin {
		return false, http.StatusForbidden, "direct access restricted to allowed origins", ""
	}
	return true, http.StatusOK, "", ""
}

func WriteCORSHeaders(w http.ResponseWriter, origin string) {
	w.Header().Set("Vary", "Origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, HEAD, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Compat-Key")
		w.Header().Set("Access-Control-Max-Age", "86400")
	}
}