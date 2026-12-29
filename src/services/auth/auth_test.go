package main

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- SHA-1 is required by the HIBP k-anonymity range API protocol
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"eth-adam/services/pkg/schema"
)

type fakeAuthStore struct {
	users    map[string]authUserRecord
	sessions map[string]sessionRecord
	creds    map[string][]webauthn.Credential
	audits   []auditEvent
	nextID   int
}

func newFakeAuthStore() *fakeAuthStore {
	return &fakeAuthStore{
		users:    make(map[string]authUserRecord),
		sessions: make(map[string]sessionRecord),
		creds:    make(map[string][]webauthn.Credential),
	}
}

func (f *fakeAuthStore) CreateUser(_ context.Context, username, email, passwordHash string, role schema.UserRole) (userProfile, error) {
	for _, rec := range f.users {
		if strings.EqualFold(rec.Profile.Username, username) || strings.EqualFold(rec.Profile.Email, email) {
			return userProfile{}, errUserExists
		}
	}
	f.nextID++
	id := fmt.Sprintf("00000000-0000-7000-8000-%012d", f.nextID)
	profile := userProfile{
		UserID:     id,
		Username:   username,
		Email:      email,
		Role:       role,
		AAL:        schema.AAL1,
		HasPasskey: false,
		Active:     true,
		CreatedAt:  time.Date(2026, 12, 21, 18, 0, 0, 0, time.UTC),
	}
	f.users[id] = authUserRecord{Profile: profile, PasswordHash: passwordHash}
	return profile, nil
}

func (f *fakeAuthStore) FindUserByIdentifier(_ context.Context, identifier string) (authUserRecord, error) {
	for _, rec := range f.users {
		if strings.EqualFold(rec.Profile.Username, identifier) || strings.EqualFold(rec.Profile.Email, identifier) {
			return rec, nil
		}
	}
	return authUserRecord{}, errNotFound
}

func (f *fakeAuthStore) CreateSession(_ context.Context, tokenHash, userID string, _ schema.UserRole, aal schema.AuthAssuranceLevel, expiresAt time.Time) error {
	rec, ok := f.users[userID]
	if !ok {
		return errNotFound
	}
	profile := rec.Profile
	profile.AAL = aal
	f.sessions[tokenHash] = sessionRecord{
		User:       profile,
		AAL:        aal,
		HasPasskey: profile.HasPasskey,
		ExpiresAt:  expiresAt,
	}
	return nil
}

func (f *fakeAuthStore) DeleteSession(_ context.Context, tokenHash string) (string, bool, error) {
	sess, ok := f.sessions[tokenHash]
	if !ok {
		return "", false, nil
	}
	delete(f.sessions, tokenHash)
	return sess.User.UserID, true, nil
}

func (f *fakeAuthStore) VerifySession(_ context.Context, tokenHash string) (sessionRecord, error) {
	sess, ok := f.sessions[tokenHash]
	if !ok || !sess.User.Active || !sess.ExpiresAt.After(time.Now().UTC()) {
		return sessionRecord{}, errNotFound
	}
	return sess, nil
}

func (f *fakeAuthStore) WriteAuditLog(_ context.Context, ev auditEvent) error {
	f.audits = append(f.audits, ev)
	return nil
}

// WebAuthn fake store methods added for Step 3 tests - AleStella01

func (f *fakeAuthStore) FindUserByID(_ context.Context, userID string) (userProfile, error) {
	rec, ok := f.users[userID]
	if !ok {
		return userProfile{}, errNotFound
	}
	profile := rec.Profile
	profile.HasPasskey = len(f.creds[userID]) > 0
	return profile, nil
}

func (f *fakeAuthStore) ElevateSessionAAL(_ context.Context, tokenHash, userID string, aal schema.AuthAssuranceLevel) error {
	sess, ok := f.sessions[tokenHash]
	if !ok || sess.User.UserID != userID {
		return errNotFound
	}
	sess.AAL = aal
	sess.User.AAL = aal
	f.sessions[tokenHash] = sess
	return nil
}

func (f *fakeAuthStore) ListWebAuthnCredentials(_ context.Context, userID string) ([]webauthn.Credential, error) {
	return append([]webauthn.Credential(nil), f.creds[userID]...), nil
}

func (f *fakeAuthStore) SaveWebAuthnCredential(_ context.Context, userID, _ string, cred webauthn.Credential) error {
	for _, existing := range f.creds {
		for _, c := range existing {
			if bytes.Equal(c.ID, cred.ID) {
				return errUserExists
			}
		}
	}
	f.creds[userID] = append(f.creds[userID], cred)
	rec := f.users[userID]
	rec.Profile.HasPasskey = true
	f.users[userID] = rec
	return nil
}

func (f *fakeAuthStore) FindUserByCredentialID(_ context.Context, credID []byte) (userProfile, error) {
	for userID, list := range f.creds {
		for _, c := range list {
			if bytes.Equal(c.ID, credID) {
				profile := f.users[userID].Profile
				profile.HasPasskey = true
				return profile, nil
			}
		}
	}
	return userProfile{}, errNotFound
}

func (f *fakeAuthStore) UpdateWebAuthnCredentialUsage(_ context.Context, credID []byte, signCount uint32, backupState bool) error {
	for userID, list := range f.creds {
		for i := range list {
			if bytes.Equal(list[i].ID, credID) {
				list[i].Authenticator.SignCount = signCount
				list[i].Flags.BackupState = backupState
				f.creds[userID] = list
				return nil
			}
		}
	}
	return errNotFound
}

func postJSON(t *testing.T, handler http.Handler, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(body); err != nil {
		t.Fatalf("encode request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

func newTestAuthServer(t *testing.T, store authStore, hibpURL string, hibpEnabled bool) *authServer {
	t.Helper()
	wa, err := newWebAuthnRP(defaultWebOrigin, "", "")
	if err != nil {
		t.Fatalf("newWebAuthnRP: %v", err)
	}
	srv, err := newAuthServer(store, []byte("test-signing-key-32-bytes-minimum"), []byte("test-audit-salt"), 15*time.Minute, hibpEnabled, hibpURL, wa)
	if err != nil {
		t.Fatalf("newAuthServer: %v", err)
	}
	return srv
}

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") || len(hash) < 32 {
		t.Fatalf("unexpected PHC hash: %q", hash)
	}
	ok, err := VerifyPassword("correct-horse-battery-staple", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password match, got ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword("wrong-password", hash)
	if err != nil || ok {
		t.Fatalf("expected mismatch, got ok=%v err=%v", ok, err)
	}
	if _, err := VerifyPassword("anything", "not-a-phc-hash"); err == nil {
		t.Fatal("expected error for malformed PHC hash")
	}
}

func TestCheckHIBP(t *testing.T) {
	const breachedPwd = "correct-horse-battery-staple"
	// #nosec G401 -- SHA-1 is required by the HIBP k-anonymity range API protocol
	sum := sha1.Sum([]byte(breachedPwd))
	full := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := full[:5], full[5:]

	hibpMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Add-Padding") != "true" {
			t.Errorf("expected Add-Padding header")
		}
		if r.URL.Path == "/range/"+prefix {
			_, _ = fmt.Fprintf(w, "00000000000000000000000000000000000:0\r\n%s:42\r\n", suffix)
			return
		}
		_, _ = fmt.Fprint(w, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n")
	}))
	defer hibpMock.Close()

	client := &http.Client{Timeout: 2 * time.Second}
	breached, err := CheckHIBP(context.Background(), client, hibpMock.URL, breachedPwd)
	if err != nil || !breached {
		t.Fatalf("expected breached=true err=nil, got %v %v", breached, err)
	}
	breached, err = CheckHIBP(context.Background(), client, hibpMock.URL, "unique-safe-passphrase-2026")
	if err != nil || breached {
		t.Fatalf("expected breached=false err=nil, got %v %v", breached, err)
	}

	errMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errMock.Close()
	if _, err := CheckHIBP(context.Background(), client, errMock.URL, breachedPwd); err == nil {
		t.Fatal("expected error on non-200 HIBP status")
	}
}

func TestRegisterLoginVerifyLogoutFlow(t *testing.T) {
	store := newFakeAuthStore()
	srv := newTestAuthServer(t, store, "", false)
	mux := srv.routes()

	rr := postJSON(t, mux, "/v1/auth/register", map[string]any{
		"username": "alessandro",
		"email":    "ale@example.org",
		"password": "very-strong-password-123",
		"role":     "DEVELOPER",
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Duplicate username/email must return 409 CONFLICT.
	rrDup := postJSON(t, mux, "/v1/auth/register", map[string]any{
		"username": "Alessandro",
		"email":    "other@example.org",
		"password": "very-strong-password-123",
		"role":     "DEVELOPER",
	})
	if rrDup.Code != http.StatusConflict {
		t.Fatalf("duplicate register status=%d want=409", rrDup.Code)
	}

	ipHash := strings.Repeat("a", 64)
	rrBadLogin := postJSON(t, mux, "/v1/auth/login", map[string]any{
		"identifier":   "alessandro",
		"password":     "wrong-password-123",
		"clientIpHash": ipHash,
	})
	if rrBadLogin.Code != http.StatusUnauthorized {
		t.Fatalf("bad login status=%d want=401", rrBadLogin.Code)
	}

	rrUnknown := postJSON(t, mux, "/v1/auth/login", map[string]any{
		"identifier":   "ghost",
		"password":     "wrong-password-123",
		"clientIpHash": ipHash,
	})
	if rrUnknown.Code != http.StatusUnauthorized {
		t.Fatalf("unknown user login status=%d want=401", rrUnknown.Code)
	}

	rrLogin := postJSON(t, mux, "/v1/auth/login", map[string]any{
		"identifier":   "ale@example.org",
		"password":     "very-strong-password-123",
		"clientIpHash": ipHash,
	})
	if rrLogin.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", rrLogin.Code, rrLogin.Body.String())
	}
	var loginResp loginResponse
	if err := json.Unmarshal(rrLogin.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if len(loginResp.SessionToken) < 32 {
		t.Fatalf("session token too short: %d", len(loginResp.SessionToken))
	}

	rrVerify := postJSON(t, mux, "/v1/auth/verify-session", map[string]any{
		"sessionToken": loginResp.SessionToken,
	})
	if rrVerify.Code != http.StatusOK {
		t.Fatalf("verify-session status=%d body=%s", rrVerify.Code, rrVerify.Body.String())
	}
	var verifyResp verifySessionResponse
	if err := json.Unmarshal(rrVerify.Body.Bytes(), &verifyResp); err != nil {
		t.Fatalf("decode verify response: %v", err)
	}
	if !verifyResp.Valid || verifyResp.AAL != schema.AAL1 || verifyResp.HasPasskey {
		t.Fatalf("unexpected verify response: %+v", verifyResp)
	}

	rrLogout := postJSON(t, mux, "/v1/auth/logout", map[string]any{
		"sessionToken": loginResp.SessionToken,
	})
	if rrLogout.Code != http.StatusNoContent {
		t.Fatalf("logout status=%d want=204", rrLogout.Code)
	}

	rrVerifyAfter := postJSON(t, mux, "/v1/auth/verify-session", map[string]any{
		"sessionToken": loginResp.SessionToken,
	})
	if rrVerifyAfter.Code != http.StatusUnauthorized {
		t.Fatalf("verify after logout status=%d want=401", rrVerifyAfter.Code)
	}

	if len(store.audits) != 6 {
		t.Fatalf("expected 6 audit events (register, conflict, bad login, unknown login, login, logout), got %d", len(store.audits))
	}
}

func TestRegisterValidationAndHIBPRejection(t *testing.T) {
	store := newFakeAuthStore()

	// Strict JSON: unknown fields and short passwords must fail with 400.
	srvNoHIBP := newTestAuthServer(t, store, "", false)
	if rr := postJSON(t, srvNoHIBP.routes(), "/v1/auth/register", map[string]any{
		"username": "alice",
		"email":    "alice@example.org",
		"password": "very-strong-password-123",
		"role":     "DEVELOPER",
		"extra":    true,
	}); rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown field status=%d want=400", rr.Code)
	}
	if rr := postJSON(t, srvNoHIBP.routes(), "/v1/auth/register", map[string]any{
		"username": "alice",
		"email":    "alice@example.org",
		"password": "short",
		"role":     "DEVELOPER",
	}); rr.Code != http.StatusBadRequest {
		t.Fatalf("short password status=%d want=400", rr.Code)
	}

	const breachedPwd = "breached-password-12345"
	// #nosec G401 -- SHA-1 is required by the HIBP k-anonymity range API protocol
	sum := sha1.Sum([]byte(breachedPwd))
	full := strings.ToUpper(hex.EncodeToString(sum[:]))
	hibpMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "%s:9\r\n", full[5:])
	}))
	defer hibpMock.Close()

	srvHIBP := newTestAuthServer(t, store, hibpMock.URL, true)
	rr := postJSON(t, srvHIBP.routes(), "/v1/auth/register", map[string]any{
		"username": "alice",
		"email":    "alice@example.org",
		"password": breachedPwd,
		"role":     "REQUESTER",
	})
	if rr.Code != http.StatusUnprocessableEntity {
		t.Fatalf("breached register status=%d want=422", rr.Code)
	}
}

func TestAuditStoresOnlySaltedClientIPHash(t *testing.T) {
	store := newFakeAuthStore()
	mux := newTestAuthServer(t, store, "", false).routes()
	received := strings.Repeat("c", 64)
	want := HashSessionToken(received, []byte("test-audit-salt"))

	register := map[string]any{
		"username":     "saltuser",
		"email":        "salt@example.org",
		"password":     "very-strong-password-123",
		"role":         "DEVELOPER",
		"clientIpHash": received,
	}
	postJSON(t, mux, "/v1/auth/register", register) // REGISTER
	postJSON(t, mux, "/v1/auth/register", register) // REGISTER_CONFLICT
	for _, password := range []string{"wrong-password-123", "very-strong-password-123"} {
		rr := postJSON(t, mux, "/v1/auth/login", map[string]any{
			"identifier": "saltuser", "password": password, "clientIpHash": received,
		})
		if rr.Code != http.StatusOK {
			continue
		}
		var resp loginResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode login response: %v", err)
		}
		postJSON(t, mux, "/v1/auth/logout", map[string]any{"sessionToken": resp.SessionToken, "clientIpHash": received})
	}
	postJSON(t, mux, "/v1/auth/webauthn/login/finish", map[string]any{
		"ceremonyId": "unknown-ceremony", "credential": map[string]any{}, "clientIpHash": received,
	})

	wantEvents := []string{"REGISTER", "REGISTER_CONFLICT", "LOGIN_FAILED", "LOGIN_SUCCESS", "LOGOUT", "WEBAUTHN_LOGIN_FAILED"}
	if len(store.audits) != len(wantEvents) {
		t.Fatalf("audit events=%+v want %v", store.audits, wantEvents)
	}
	for i, ev := range store.audits {
		if ev.EventType != wantEvents[i] || ev.IPHash != want {
			t.Errorf("event %d: type=%s ipHash=%s want type=%s ipHash=%s", i, ev.EventType, ev.IPHash, wantEvents[i], want)
		}
	}
}

func TestAuditClientIPHashIsOptionalOnRegisterAndLogout(t *testing.T) {
	store := newFakeAuthStore()
	mux := newTestAuthServer(t, store, "", false).routes()
	placeholder := HashSessionToken("gateway", []byte("test-audit-salt"))
	register := map[string]any{
		"username": "noiphash",
		"email":    "noip@example.org",
		"password": "very-strong-password-123",
		"role":     "DEVELOPER",
	}
	if rr := postJSON(t, mux, "/v1/auth/register", register); rr.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", rr.Code, rr.Body.String())
	}
	rr := postJSON(t, mux, "/v1/auth/login", map[string]any{
		"identifier": "noiphash", "password": "very-strong-password-123", "clientIpHash": strings.Repeat("a", 64),
	})
	var resp loginResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode login response: %v", err)
	}

	for _, bad := range []string{"abc", strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		register["clientIpHash"] = bad
		if rr := postJSON(t, mux, "/v1/auth/register", register); rr.Code != http.StatusBadRequest {
			t.Errorf("register with clientIpHash=%q status=%d want=400", bad, rr.Code)
		}
		if rr := postJSON(t, mux, "/v1/auth/logout", map[string]any{"sessionToken": resp.SessionToken, "clientIpHash": bad}); rr.Code != http.StatusBadRequest {
			t.Errorf("logout with clientIpHash=%q status=%d want=400", bad, rr.Code)
		}
	}
	if len(store.sessions) != 1 {
		t.Fatalf("rejected logout must keep the session, sessions=%d", len(store.sessions))
	}

	if rr := postJSON(t, mux, "/v1/auth/logout", map[string]any{"sessionToken": resp.SessionToken}); rr.Code != http.StatusNoContent {
		t.Fatalf("logout status=%d want=204", rr.Code)
	}
	for _, ev := range store.audits {
		if ev.EventType != "LOGIN_SUCCESS" && ev.IPHash != placeholder {
			t.Errorf("%s without clientIpHash: ipHash=%s want placeholder", ev.EventType, ev.IPHash)
		}
	}
}
