package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

func TestWriteUpstreamErrorMasksJSONAndNormalizesStatus(t *testing.T) {
	gateway := &gatewayServer{}
	recorder := httptest.NewRecorder()
	gateway.writeUpstreamError(recorder, http.StatusInternalServerError, nil, []byte(
		`{"error":"database password must not leak","code":"DB_ERROR"}`,
	))
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("status=%d, want 502", recorder.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode public error: %v", err)
	}
	if payload["code"] != "UPSTREAM_ERROR" || strings.Contains(recorder.Body.String(), "database password") ||
		strings.Contains(recorder.Body.String(), "DB_ERROR") {
		t.Fatalf("upstream details leaked: %s", recorder.Body.String())
	}

	// I codici già previsti dal contratto pubblico possono essere conservati,
	// ma il dettaglio testuale dell'upstream resta masked.
	recorder = httptest.NewRecorder()
	gateway.writeUpstreamError(recorder, http.StatusUnprocessableEntity, nil, []byte(
		`{"error":"dettaglio interno","code":"BREACHED_PASSWORD"}`,
	))
	if recorder.Code != http.StatusUnprocessableEntity || !strings.Contains(recorder.Body.String(), "BREACHED_PASSWORD") ||
		strings.Contains(recorder.Body.String(), "dettaglio interno") {
		t.Fatalf("unexpected safe upstream error: %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestClientIPUsesRightmostForwardedAddress(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.10:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.99, 198.51.100.7")
	if got := clientIP(req); got != "198.51.100.7" {
		t.Fatalf("clientIP=%q, want the address appended by Caddy", got)
	}

	// Se l'ultimo elemento non è un IP valido non si risale a un valore
	// potenzialmente spoofato: si usa il peer diretto.
	req.Header.Set("X-Forwarded-For", "203.0.113.99, not-an-ip")
	if got := clientIP(req); got != "192.0.2.10" {
		t.Fatalf("clientIP=%q, want direct peer fallback", got)
	}
}

func TestRateLimiterBoundsActiveKeys(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	limiter := newRateLimiter(1000, time.Minute, func() time.Time { return now })
	for i := 0; i < maxRateKeys; i++ {
		limiter.entries[fmt.Sprintf("key-%d", i)] = rateLimitEntry{windowStart: now}
	}
	if ok, _ := limiter.allow("new-key"); ok {
		t.Fatal("a new key was allowed while the bounded map was full")
	}
	if len(limiter.entries) != maxRateKeys {
		t.Fatalf("map size=%d, want %d", len(limiter.entries), maxRateKeys)
	}

	// Dopo la finestra tutte le entry scadono e il limiter torna operativo.
	now = now.Add(2 * time.Minute)
	if ok, _ := limiter.allow("new-key"); !ok {
		t.Fatal("limiter did not recover after expired entries were removed")
	}
}

func TestWebAuthnRegisterFinishPreservesExistingCookie(t *testing.T) {
	gateway := newGatewayTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/verify-session":
			writeTestJSON(w, http.StatusOK, verifySessionResponse{
				Valid: true,
				User:  testGatewayUser(schema.RoleDeveloper, schema.AAL1),
				AAL:   schema.AAL1,
			})
		case "/v1/auth/webauthn/register/finish":
			writeTestJSON(w, http.StatusOK, verifySessionResponse{
				Valid:      true,
				User:       testGatewayUser(schema.RoleDeveloper, schema.AAL2),
				AAL:        schema.AAL2,
				HasPasskey: true,
			})
		default:
			writeTestJSON(w, http.StatusNotFound, map[string]string{"error": "not found", "code": "NOT_FOUND"})
		}
	}))

	recorder := performGatewayRequest(
		gateway.routes(), http.MethodPost, "/api/v1/auth/webauthn/register/finish",
		`{"ceremonyId":"ceremony-1","credential":{}}`, testSessionToken,
	)
	if recorder.Code != http.StatusOK {
		t.Fatalf("register finish status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == sessionCookieName {
			t.Fatalf("existing session cookie was reset without its expiry: %+v", cookie)
		}
	}
}

func TestOptionalSessionAllowsPasswordlessLoginWithExpiredCookie(t *testing.T) {
	beginCalls := 0
	gateway := newGatewayTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/verify-session":
			writeTestJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid", "code": "UNAUTHORIZED"})
		case "/v1/auth/webauthn/login/begin":
			beginCalls++
			var request map[string]string
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode begin request: %v", err)
			}
			if request["sessionToken"] != "" {
				t.Errorf("expired session token was forwarded: %q", request["sessionToken"])
			}
			writeTestJSON(w, http.StatusOK, map[string]any{"ceremonyId": "ceremony-1", "options": map[string]any{}})
		default:
			writeTestJSON(w, http.StatusNotFound, map[string]string{"error": "not found", "code": "NOT_FOUND"})
		}
	}))

	recorder := performGatewayRequest(
		gateway.routes(), http.MethodPost, "/api/v1/auth/webauthn/login/begin", `{}`, "expired-token",
	)
	if recorder.Code != http.StatusOK || beginCalls != 1 {
		t.Fatalf("passwordless begin status=%d calls=%d body=%s", recorder.Code, beginCalls, recorder.Body.String())
	}
	cookies := recorder.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != sessionCookieName || cookies[0].Value != "" {
		t.Fatalf("expired cookie was not cleared: %+v", cookies)
	}
}

// Login e registrazione seguono la stessa policy Fetch Metadata delle altre mutazioni.
func TestLoginAndRegisterRequireSameOriginFetchMetadata(t *testing.T) {
	sites := map[string]bool{"": false, "cross-site": false, "same-site": false, "same-origin": true, "none": true}
	for _, path := range []string{"/api/v1/auth/login", "/api/v1/auth/register"} {
		for site, allowed := range sites {
			req := httptest.NewRequest(http.MethodPost, path, nil)
			if site != "" {
				req.Header.Set("Sec-Fetch-Site", site)
			}
			if got := csrfAllowed(req); got != allowed {
				t.Errorf("%s Sec-Fetch-Site=%q allowed=%v, want %v", path, site, got, allowed)
			}
			if allowed {
				continue
			}
			recorder := httptest.NewRecorder()
			(&gatewayServer{}).routes().ServeHTTP(recorder, req)
			if recorder.Code != http.StatusForbidden {
				t.Errorf("%s Sec-Fetch-Site=%q status=%d, want 403", path, site, recorder.Code)
			}
		}
	}
}

// upstreamFailing simula auth e oracle che rispondono con lo stesso errore.
func upstreamFailing(status int, retryAfter, code string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/verify-session" {
			writeTestJSON(w, http.StatusOK, verifySessionResponse{
				Valid: true,
				User:  testGatewayUser(schema.RoleDeveloper, schema.AAL1),
				AAL:   schema.AAL1,
			})
			return
		}
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		writeTestJSON(w, status, map[string]string{"error": "dettaglio interno", "code": code})
	}
}

func TestRepositoryErrorCodesKeepOwnMessage(t *testing.T) {
	messages := map[string]string{
		"COMMIT_NOT_ON_DEFAULT_BRANCH": "Il commit non appartiene al branch di default.",
		"REPO_NOT_ACCESSIBLE":          "Repository o commit non accessibile su GitHub.",
	}
	for code, message := range messages {
		gateway := newGatewayTestServer(t, upstreamFailing(http.StatusUnprocessableEntity, "", code))
		recorder := performGatewayRequest(gateway.routes(), http.MethodPost, "/api/v1/jobs/prepare",
			`{"repoUrl":"https://github.com/owner/repo"}`, testSessionToken)
		var payload map[string]string
		if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode public error: %v", err)
		}
		if recorder.Code != http.StatusUnprocessableEntity || payload["code"] != code || payload["error"] != message {
			t.Errorf("%s: status=%d body=%s", code, recorder.Code, recorder.Body.String())
		}
	}
}

func TestUpstreamRetryAfterIsValidated(t *testing.T) {
	cases := []struct {
		status     int
		sent, want string
	}{
		{http.StatusServiceUnavailable, "30", "30"},
		{http.StatusTooManyRequests, "30", "30"},
		{http.StatusServiceUnavailable, "1", "1"},
		{http.StatusTooManyRequests, "3600", "3600"},
		{http.StatusServiceUnavailable, "0", ""},
		{http.StatusServiceUnavailable, "3601", ""},
		{http.StatusTooManyRequests, "99999", ""},
		{http.StatusTooManyRequests, "-5", ""},
		{http.StatusTooManyRequests, "+30", ""},
		{http.StatusServiceUnavailable, "Wed, 21 Oct 2026 07:28:00 GMT", ""},
		{http.StatusServiceUnavailable, "soon", ""},
		{http.StatusInternalServerError, "30", ""},
		{http.StatusUnprocessableEntity, "30", ""},
		{http.StatusOK, "30", ""},
	}
	for _, tc := range cases {
		gateway := newGatewayTestServer(t, upstreamFailing(tc.status, tc.sent, "UPSTREAM_ERROR"))
		handler := gateway.routes()
		proxied := performGatewayRequest(handler, http.MethodGet, "/api/v1/notifications", "", testSessionToken)
		if got := proxied.Header().Get("Retry-After"); got != tc.want {
			t.Errorf("proxied status=%d sent=%q: Retry-After=%q, want %q", tc.status, tc.sent, got, tc.want)
		}
		called := performGatewayRequest(handler, http.MethodPost, "/api/v1/auth/login",
			`{"identifier":"alice","password":"a-strong-password"}`, "")
		if got := called.Header().Get("Retry-After"); got != tc.want {
			t.Errorf("callJSON status=%d sent=%q: Retry-After=%q, want %q", tc.status, tc.sent, got, tc.want)
		}
	}
}

func TestLocalRateLimitSendsSecondsLeftInWindow(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	gateway := newGatewayTestServer(t, upstreamFailing(http.StatusUnauthorized, "", "UNAUTHORIZED"))
	gateway.ipLimiter = newRateLimiter(1, time.Minute, func() time.Time { return now })
	gateway.sessionLimiter = newRateLimiter(1, time.Minute, func() time.Time { return now })
	handler := gateway.routes()
	login := func() *httptest.ResponseRecorder {
		return performGatewayRequest(handler, http.MethodPost, "/api/v1/auth/login",
			`{"identifier":"alice","password":"a-strong-password"}`, "")
	}
	if got := login().Header().Get("Retry-After"); got != "" {
		t.Fatalf("allowed request carries Retry-After=%q", got)
	}
	for elapsed, want := range map[time.Duration]string{
		0:                        "60",
		20500 * time.Millisecond: "40",
		59999 * time.Millisecond: "1",
	} {
		now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(elapsed)
		recorder := login()
		if recorder.Code != http.StatusTooManyRequests || recorder.Header().Get("Retry-After") != want {
			t.Errorf("after %v: status=%d Retry-After=%q, want 429 %q", elapsed, recorder.Code, recorder.Header().Get("Retry-After"), want)
		}
	}
}

func TestFullIPMapDoesNotBlockValidSessions(t *testing.T) {
	upstream := httptest.NewServer(upstreamFailing(http.StatusNotFound, "", "NOT_FOUND"))
	t.Cleanup(upstream.Close)
	gateway, err := newGatewayServer(upstream.URL, upstream.URL, upstream.URL, upstream.Client())
	if err != nil {
		t.Fatalf("newGatewayServer: %v", err)
	}
	known := httptest.NewRequest(http.MethodGet, "/", nil)
	known.RemoteAddr = "192.0.2.25:4321"
	now := time.Now().UTC()
	gateway.ipLimiter.entries["ip:"+clientIPHash(known)] = rateLimitEntry{windowStart: now}
	for i := 1; i < maxRateKeys; i++ {
		gateway.ipLimiter.entries[fmt.Sprintf("ip:%d", i)] = rateLimitEntry{windowStart: now}
	}
	handler := gateway.routes()

	recorder := performGatewayRequest(handler, http.MethodPost, "/api/v1/jobs/prepare",
		`{"repoUrl":"https://github.com/owner/repo"}`, testSessionToken)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("valid session status=%d body=%s, want the upstream answer", recorder.Code, recorder.Body.String())
	}

	unknown := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{}`))
	unknown.RemoteAddr = "198.51.100.200:4321"
	unknown.Header.Set("Sec-Fetch-Site", "same-origin")
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, unknown)
	if recorder.Code != http.StatusTooManyRequests || recorder.Header().Get("Retry-After") == "" {
		t.Fatalf("IP beyond the bound status=%d Retry-After=%q", recorder.Code, recorder.Header().Get("Retry-After"))
	}
	if len(gateway.ipLimiter.entries) != maxRateKeys {
		t.Fatalf("IP map size=%d, want %d", len(gateway.ipLimiter.entries), maxRateKeys)
	}
}

func TestRevokeWaitsLongerThanOtherUpstreamCalls(t *testing.T) {
	const delay = 600 * time.Millisecond
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/verify-session" {
			writeTestJSON(w, http.StatusOK, verifySessionResponse{
				Valid:      true,
				User:       testGatewayUser(schema.RoleDeveloper, schema.AAL2),
				AAL:        schema.AAL2,
				HasPasskey: true,
			})
			return
		}
		select {
		case <-time.After(delay):
			writeTestJSON(w, http.StatusOK, map[string]any{"state": "CERTIFIED"})
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(upstream.Close)
	client := upstream.Client()
	client.Timeout = 200 * time.Millisecond // non deve tagliare la revoca
	gateway, err := newGatewayServer(upstream.URL, upstream.URL, upstream.URL, client)
	if err != nil {
		t.Fatalf("newGatewayServer: %v", err)
	}
	if gateway.upstreamTimeout != 30*time.Second || gateway.revokeTimeout != 100*time.Second {
		t.Fatalf("default limits=%v/%v, want 30s/100s", gateway.upstreamTimeout, gateway.revokeTimeout)
	}
	gateway.upstreamTimeout = 200 * time.Millisecond
	gateway.revokeTimeout = 10 * time.Second
	handler := gateway.routes()
	certPath := "/api/v1/certificates/" + strings.Repeat("d", 64)

	cases := []struct {
		name, method, path, body string
		want                     int
	}{
		{"proxied", http.MethodGet, certPath, "", http.StatusBadGateway},
		{"job detail", http.MethodGet, "/api/v1/jobs/job-12345678", "", http.StatusBadGateway},
		{"callJSON", http.MethodPost, "/api/v1/auth/login", `{"identifier":"alice","password":"a-strong-password"}`, http.StatusServiceUnavailable},
		{"revoke", http.MethodPost, certPath + "/revoke", `{"reason":"compromised key"}`, http.StatusOK},
	}
	for _, tc := range cases {
		token := testSessionToken
		if tc.name == "callJSON" {
			token = ""
		}
		recorder := performGatewayRequest(handler, tc.method, tc.path, tc.body, token)
		if recorder.Code != tc.want {
			t.Errorf("%s: status=%d body=%s, want %d", tc.name, recorder.Code, recorder.Body.String(), tc.want)
		}
	}
}
