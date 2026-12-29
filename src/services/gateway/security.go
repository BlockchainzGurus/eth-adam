package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	apierr "eth-adam/services/pkg/errors"
)

const (
	sessionCookieName = "__Host-session"
	defaultRateLimit  = 10
	defaultRateWindow = time.Minute
	maxRateKeys       = 10000
)

var requestIDRe = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)

// rateLimiter is a small fixed-window limiter. Keys contain hashes, never raw
// session tokens or IP addresses, and the map is bounded to avoid unbounded growth.
type rateLimiter struct {
	mu      sync.Mutex
	entries map[string]rateLimitEntry
	limit   int
	window  time.Duration
	now     func() time.Time
}

type rateLimitEntry struct {
	windowStart time.Time
	count       int
}

func newRateLimiter(limit int, window time.Duration, now func() time.Time) *rateLimiter {
	if limit <= 0 {
		limit = defaultRateLimit
	}
	if window <= 0 {
		window = defaultRateWindow
	}
	if now == nil {
		now = time.Now
	}
	return &rateLimiter{
		entries: make(map[string]rateLimitEntry),
		limit:   limit,
		window:  window,
		now:     now,
	}
}

// allow reports whether key may proceed; when it may not, it also returns how
// long the caller has to wait.
func (l *rateLimiter) allow(key string) (bool, time.Duration) {
	now := l.now().UTC()
	l.mu.Lock()
	defer l.mu.Unlock()

	entry, ok := l.entries[key]
	if ok && !now.Before(entry.windowStart.Add(l.window)) {
		// La chiave scaduta non occupa più spazio nel bounded map.
		delete(l.entries, key)
		ok = false
	}
	if !ok {
		l.removeExpired(now)
		if len(l.entries) >= maxRateKeys {
			// Se tutte le entry sono attive non possiamo creare nuove chiavi:
			// rifiutiamo fail-closed invece di lasciare crescere la mappa.
			return false, l.window
		}
		entry = rateLimitEntry{windowStart: now}
	}
	if entry.count >= l.limit {
		l.entries[key] = entry
		return false, entry.windowStart.Add(l.window).Sub(now)
	}
	entry.count++
	l.entries[key] = entry
	return true, 0
}

// removeExpired elimina le entry fuori finestra; va chiamato con l.mu bloccato.
func (l *rateLimiter) removeExpired(now time.Time) {
	for key, candidate := range l.entries {
		if !now.Before(candidate.windowStart.Add(l.window)) {
			delete(l.entries, key)
		}
	}
}

func (s *gatewayServer) checkIPRateLimit(w http.ResponseWriter, r *http.Request) bool {
	if s.ipLimiter == nil {
		return true
	}
	if ok, wait := s.ipLimiter.allow("ip:" + clientIPHash(r)); !ok {
		writeRateLimited(w, wait)
		return false
	}
	return true
}

func (s *gatewayServer) checkSessionRateLimit(w http.ResponseWriter, sessionToken string) bool {
	if s.sessionLimiter == nil || sessionToken == "" {
		return true
	}
	digest := sha256.Sum256([]byte(sessionToken))
	if ok, wait := s.sessionLimiter.allow("session:" + hex.EncodeToString(digest[:])); !ok {
		writeRateLimited(w, wait)
		return false
	}
	return true
}

// writeRateLimited answers 429 with the wait in whole seconds, rounded up.
func writeRateLimited(w http.ResponseWriter, wait time.Duration) {
	seconds := max(int64((wait+time.Second-1)/time.Second), 1)
	w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
	apierr.WritePublic(w, http.StatusTooManyRequests, "RATE_LIMITED", "Limite di richiesta superato. Riprova più tardi.", nil)
}

func (s *gatewayServer) checkRateLimit(w http.ResponseWriter, r *http.Request, sessionToken string) bool {
	return s.checkIPRateLimit(w, r) && s.checkSessionRateLimit(w, sessionToken)
}

// csrfAllowed implements the Fetch Metadata policy from api-contracts.md.
// No mutation is exempt: a cross-site login or registration is login CSRF.
func csrfAllowed(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return false
	}
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	return site == "same-origin" || site == "none"
}

func sessionTokenFromRequest(r *http.Request) (string, bool) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return "", false
	}
	return cookie.Value, true
}

func setSessionCookie(w http.ResponseWriter, token string, expires time.Time, now time.Time) {
	cookie := &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	}
	if !expires.IsZero() {
		cookie.Expires = expires.UTC()
		if seconds := int(expires.Sub(now.UTC()).Seconds()); seconds > 0 {
			cookie.MaxAge = seconds
		}
	}
	http.SetCookie(w, cookie)
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0).UTC(),
	})
}

func clientIP(r *http.Request) string {
	// Caddy è il proxy trusted e accoda l'IP del peer alla fine di
	// X-Forwarded-For. Leggendo da destra non possiamo fidarci del primo
	// valore, che un client potrebbe avere fornito arbitrariamente.
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		parts := strings.Split(forwarded, ",")
		if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
			return ip.String()
		}
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
	}
	if ip := net.ParseIP(r.RemoteAddr); ip != nil {
		return ip.String()
	}
	return "unknown"
}

func clientIPHash(r *http.Request) string {
	digest := sha256.Sum256([]byte(clientIP(r)))
	return hex.EncodeToString(digest[:])
}

func requestID(r *http.Request) string {
	if id := r.Header.Get("X-Request-ID"); requestIDRe.MatchString(id) {
		return id
	}
	return newRequestID()
}

func newRequestID() string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		// Correlation IDs are not security tokens; still keep the header bounded
		// and well-formed if the system random source is unavailable.
		return "00000000-0000-4000-8000-000000000000"
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	encoded := hex.EncodeToString(raw)
	return encoded[0:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:32]
}
