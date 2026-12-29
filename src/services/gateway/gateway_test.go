package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

var (
	testSessionToken = strings.Repeat("a", 43)
	testAAL2Token    = strings.Repeat("b", 43)
	testRequesterTok = strings.Repeat("c", 43)
	testUserID       = "00000000-0000-7000-8000-000000000001"
)

func testGatewayUser(role schema.UserRole, aal schema.AuthAssuranceLevel) gatewayUser {
	return gatewayUser{
		UserID:     testUserID,
		Username:   "alice",
		Email:      "alice@example.org",
		Role:       role,
		AAL:        aal,
		HasPasskey: aal == schema.AAL2,
		Active:     true,
		CreatedAt:  time.Date(2026, 12, 21, 18, 0, 0, 0, time.UTC),
	}
}

func newGatewayTestServer(t *testing.T, handler http.Handler) *gatewayServer {
	t.Helper()
	upstream := httptest.NewServer(handler)
	t.Cleanup(upstream.Close)
	gateway, err := newGatewayServer(upstream.URL, upstream.URL, upstream.URL, upstream.Client())
	if err != nil {
		t.Fatalf("newGatewayServer: %v", err)
	}
	gateway.ipLimiter = newRateLimiter(1000, time.Minute, time.Now)
	gateway.sessionLimiter = newRateLimiter(1000, time.Minute, time.Now)
	return gateway
}

func performGatewayRequest(handler http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.25:4321"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: token})
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	return recorder
}

func writeTestJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func TestLoginSetsSecureCookieWithoutExposingToken(t *testing.T) {
	var receivedIPHash string
	gateway := newGatewayTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/auth/login" {
			writeTestJSON(w, http.StatusNotFound, map[string]string{"error": "not found", "code": "NOT_FOUND"})
			return
		}
		var request map[string]string
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode login request: %v", err)
		}
		receivedIPHash = request["clientIpHash"]
		writeTestJSON(w, http.StatusOK, internalLoginResponse{
			SessionToken: testSessionToken,
			ExpiresAt:    time.Now().Add(15 * time.Minute),
			User:         testGatewayUser(schema.RoleDeveloper, schema.AAL1),
		})
	}))

	recorder := performGatewayRequest(gateway.routes(), http.MethodPost, "/api/v1/auth/login", `{"identifier":"alice","password":"a-strong-password"}`, "")
	if recorder.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if len(receivedIPHash) != 64 || strings.Contains(receivedIPHash, "192.0.2.25") {
		t.Fatalf("client IP was not hashed correctly: %q", receivedIPHash)
	}
	if strings.Contains(recorder.Body.String(), "sessionToken") || strings.Contains(recorder.Body.String(), testSessionToken) {
		t.Fatalf("session token leaked in public response: %s", recorder.Body.String())
	}
	var user gatewayUser
	if err := json.Unmarshal(recorder.Body.Bytes(), &user); err != nil || user.UserID != testUserID {
		t.Fatalf("unexpected public user response: %+v, err=%v", user, err)
	}
	cookies := recorder.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected one session cookie, got %d", len(cookies))
	}
	cookie := cookies[0]
	if cookie.Name != sessionCookieName || cookie.Value != testSessionToken || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" {
		t.Fatalf("unsafe session cookie: %+v", cookie)
	}
}

func TestSessionRBACCSRFAndAAL2Revoke(t *testing.T) {
	certHash := strings.Repeat("d", 64)
	revokeCalls := 0
	gateway := newGatewayTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/verify-session":
			var request map[string]string
			_ = json.NewDecoder(r.Body).Decode(&request)
			token := request["sessionToken"]
			user := testGatewayUser(schema.RoleDeveloper, schema.AAL1)
			aAL := schema.AAL1
			switch token {
			case testAAL2Token:
				user = testGatewayUser(schema.RoleDeveloper, schema.AAL2)
				aAL = schema.AAL2
			case testRequesterTok:
				user = testGatewayUser(schema.RoleRequester, schema.AAL1)
			case testSessionToken:
			default:
				writeTestJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid", "code": "UNAUTHORIZED"})
				return
			}
			writeTestJSON(w, http.StatusOK, verifySessionResponse{Valid: true, User: user, AAL: aAL, HasPasskey: aAL == schema.AAL2})
		case "/v1/certificates/" + certHash + "/revoke":
			revokeCalls++
			var request map[string]string
			_ = json.NewDecoder(r.Body).Decode(&request)
			if request["userId"] != testUserID || request["reason"] != "compromised key" {
				t.Errorf("unexpected revoke request: %+v", request)
			}
			writeTestJSON(w, http.StatusOK, map[string]any{"revoked": true})
		default:
			writeTestJSON(w, http.StatusNotFound, map[string]string{"error": "not found", "code": "NOT_FOUND"})
		}
	}))
	handler := gateway.routes()
	path := "/api/v1/certificates/" + certHash + "/revoke"

	recorder := performGatewayRequest(handler, http.MethodPost, path, `{"reason":"compromised key"}`, testSessionToken)
	if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), "STEP_UP_REQUIRED") {
		t.Fatalf("AAL1 revoke status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if revokeCalls != 0 {
		t.Fatal("AAL1 request reached the revoke upstream")
	}

	recorder = performGatewayRequest(handler, http.MethodPost, path, `{"reason":"compromised key"}`, testAAL2Token)
	if recorder.Code != http.StatusOK || revokeCalls != 1 {
		t.Fatalf("AAL2 revoke status=%d calls=%d body=%s", recorder.Code, revokeCalls, recorder.Body.String())
	}

	recorder = performGatewayRequest(handler, http.MethodGet, "/api/v1/jobs", "", testRequesterTok)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("requester jobs status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/jobs/prepare", strings.NewReader(`{"repoUrl":"https://github.com/owner/repo"}`))
	req.RemoteAddr = "192.0.2.25:4321"
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: testSessionToken})
	// Deliberately omit Sec-Fetch-Site: mutating browser requests must fail closed.
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("missing Fetch Metadata status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestRevokeReasonCountsCharacters(t *testing.T) {
	certHash := strings.Repeat("d", 64)
	var forwarded []string
	gateway := newGatewayTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/verify-session" {
			writeTestJSON(w, http.StatusOK, verifySessionResponse{
				Valid: true, User: testGatewayUser(schema.RoleDeveloper, schema.AAL2), AAL: schema.AAL2, HasPasskey: true,
			})
			return
		}
		var request map[string]string
		_ = json.NewDecoder(r.Body).Decode(&request)
		forwarded = append(forwarded, request["reason"])
		writeTestJSON(w, http.StatusOK, map[string]any{"revoked": true})
	}))
	handler := gateway.routes()
	revoke := func(reason string) int {
		body, _ := json.Marshal(map[string]string{"reason": reason})
		return performGatewayRequest(handler, http.MethodPost, "/api/v1/certificates/"+certHash+"/revoke", string(body), testAAL2Token).Code
	}

	longest := strings.Repeat("è", 200)
	if code := revoke(longest); code != http.StatusOK {
		t.Fatalf("200 characters: %d", code)
	}
	for _, reason := range []string{strings.Repeat("è", 201), "èè"} {
		if code := revoke(reason); code != http.StatusBadRequest {
			t.Errorf("%d characters: %d", len([]rune(reason)), code)
		}
	}
	if len(forwarded) != 1 || forwarded[0] != longest {
		t.Fatalf("forwarded reasons: %d", len(forwarded))
	}
}

func TestListJobsUsesAuthenticatedUserID(t *testing.T) {
	gateway := newGatewayTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/verify-session":
			writeTestJSON(w, http.StatusOK, verifySessionResponse{
				Valid: true,
				User:  testGatewayUser(schema.RoleDeveloper, schema.AAL1),
				AAL:   schema.AAL1,
			})
		case "/v1/jobs":
			if got := r.URL.Query().Get("userId"); got != testUserID {
				t.Errorf("upstream userId=%q, want %q", got, testUserID)
			}
			if got := r.URL.Query().Get("limit"); got != "5" {
				t.Errorf("upstream limit=%q, want 5", got)
			}
			writeTestJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		default:
			writeTestJSON(w, http.StatusNotFound, map[string]string{"error": "not found", "code": "NOT_FOUND"})
		}
	}))

	recorder := performGatewayRequest(gateway.routes(), http.MethodGet, "/api/v1/jobs?userId=attacker&limit=5", "", testSessionToken)
	if recorder.Code != http.StatusOK {
		t.Fatalf("list jobs status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestWebAuthnRegisterBeginBindsSessionUser(t *testing.T) {
	gateway := newGatewayTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/verify-session":
			writeTestJSON(w, http.StatusOK, verifySessionResponse{
				Valid: true,
				User:  testGatewayUser(schema.RoleDeveloper, schema.AAL1),
				AAL:   schema.AAL1,
			})
		case "/v1/auth/webauthn/register/begin":
			var request map[string]string
			_ = json.NewDecoder(r.Body).Decode(&request)
			if request["userId"] != testUserID {
				t.Errorf("WebAuthn userId=%q, want session user %q", request["userId"], testUserID)
			}
			writeTestJSON(w, http.StatusOK, map[string]any{"ceremonyId": "ceremony-1", "options": map[string]any{"challenge": "challenge"}})
		default:
			writeTestJSON(w, http.StatusNotFound, map[string]string{"error": "not found", "code": "NOT_FOUND"})
		}
	}))

	recorder := performGatewayRequest(gateway.routes(), http.MethodPost, "/api/v1/auth/webauthn/register/begin", `{"userId":"attacker","label":"Laptop"}`, testSessionToken)
	if recorder.Code != http.StatusOK {
		t.Fatalf("register begin status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

func TestRateLimitAndMaskedUpstreamError(t *testing.T) {
	gateway := newGatewayTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/login" {
			writeTestJSON(w, http.StatusOK, internalLoginResponse{
				SessionToken: testSessionToken,
				ExpiresAt:    time.Now().Add(time.Minute),
				User:         testGatewayUser(schema.RoleDeveloper, schema.AAL1),
			})
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("database password must not leak"))
	}))
	gateway.ipLimiter = newRateLimiter(1, time.Minute, time.Now)
	gateway.sessionLimiter = newRateLimiter(1, time.Minute, time.Now)
	handler := gateway.routes()
	body := `{"identifier":"alice","password":"a-strong-password"}`
	if recorder := performGatewayRequest(handler, http.MethodPost, "/api/v1/auth/login", body, ""); recorder.Code != http.StatusOK {
		t.Fatalf("first login status=%d", recorder.Code)
	}
	if recorder := performGatewayRequest(handler, http.MethodPost, "/api/v1/auth/login", body, ""); recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("second login status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	// Use a separate gateway so the rate limiter does not hide the upstream error path.
	other := newGatewayTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("database password must not leak"))
	}))
	recorder := performGatewayRequest(other.routes(), http.MethodPost, "/api/v1/auth/register", `{"username":"alice","email":"alice@example.org","password":"a-strong-password","role":"DEVELOPER"}`, "")
	if recorder.Code != http.StatusBadGateway || strings.Contains(recorder.Body.String(), "database password") {
		t.Fatalf("unmasked upstream error: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

// TestValidGatewayUser verifica gli stati che non possono essere propagati come
// sessione valida, in particolare AAL2 senza una passkey associata.
func TestValidGatewayUser(t *testing.T) {
	valid := testGatewayUser(schema.RoleDeveloper, schema.AAL1)
	if !validGatewayUser(valid) {
		t.Fatal("expected valid AAL1 profile to be accepted")
	}
	tests := []struct {
		name   string
		mutate func(*gatewayUser)
	}{
		{name: "inactive user", mutate: func(user *gatewayUser) { user.Active = false }},
		{name: "unknown role", mutate: func(user *gatewayUser) { user.Role = "UNKNOWN" }},
		{name: "AAL2 without passkey", mutate: func(user *gatewayUser) {
			user.AAL = schema.AAL2
			user.HasPasskey = false
		}},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			user := valid
			testCase.mutate(&user)
			if validGatewayUser(user) {
				t.Fatal("expected invalid profile to be rejected")
			}
		})
	}
}

// TestLoginRejectsInvalidUpstreamProfile verifica che il gateway non emetta
// un cookie quando auth restituisce un profilo non valido con status 200.
func TestLoginRejectsInvalidUpstreamProfile(t *testing.T) {
	gateway := newGatewayTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		user := testGatewayUser(schema.RoleDeveloper, schema.AAL1)
		user.Active = false
		writeTestJSON(w, http.StatusOK, internalLoginResponse{
			SessionToken: testSessionToken,
			ExpiresAt:    time.Now().Add(time.Minute),
			User:         user,
		})
	}))
	recorder := performGatewayRequest(gateway.routes(), http.MethodPost, "/api/v1/auth/login", `{"identifier":"alice","password":"a-strong-password"}`, "")
	if recorder.Code != http.StatusBadGateway {
		t.Fatalf("invalid upstream profile status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	if cookies := recorder.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("invalid profile must not set a session cookie: %+v", cookies)
	}
}

// Anche registrazione e logout portano ad auth l'hash dell'IP, per l'audit log.
func TestRegisterAndLogoutSendClientIPHash(t *testing.T) {
	received := map[string]string{}
	gateway := newGatewayTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/verify-session" {
			writeTestJSON(w, http.StatusOK, verifySessionResponse{
				Valid: true,
				User:  testGatewayUser(schema.RoleDeveloper, schema.AAL1),
				AAL:   schema.AAL1,
			})
			return
		}
		var request map[string]string
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode %s: %v", r.URL.Path, err)
		}
		received[r.URL.Path] = request["clientIpHash"]
		if r.URL.Path == "/v1/auth/logout" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if request["username"] != "alice" || request["role"] != "DEVELOPER" {
			t.Errorf("register fields lost: %v", request)
		}
		writeTestJSON(w, http.StatusCreated, testGatewayUser(schema.RoleDeveloper, schema.AAL1))
	}))
	handler := gateway.routes()

	recorder := performGatewayRequest(handler, http.MethodPost, "/api/v1/auth/register",
		`{"username":"alice","email":"alice@example.org","password":"a-strong-password","role":"DEVELOPER"}`, "")
	if recorder.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	recorder = performGatewayRequest(handler, http.MethodPost, "/api/v1/auth/logout", "", testSessionToken)
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("logout status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	sum := sha256.Sum256([]byte("192.0.2.25"))
	want := hex.EncodeToString(sum[:])
	for _, path := range []string{"/v1/auth/register", "/v1/auth/logout"} {
		if received[path] != want {
			t.Errorf("%s clientIpHash=%q, want %q", path, received[path], want)
		}
	}

	// Il campo è calcolato dal gateway: il client non può fornirlo.
	recorder = performGatewayRequest(handler, http.MethodPost, "/api/v1/auth/register",
		`{"username":"alice","email":"alice@example.org","password":"a-strong-password","role":"DEVELOPER","clientIpHash":"x"}`, "")
	if recorder.Code != http.StatusBadRequest {
		t.Errorf("client-supplied clientIpHash status=%d", recorder.Code)
	}
}
