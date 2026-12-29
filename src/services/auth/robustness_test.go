package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

func TestCheckHIBPRejectsOversizedResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", maxHIBPBodyBytes+1)))
	}))
	defer server.Close()

	client := &http.Client{Timeout: 2 * time.Second}
	breached, err := CheckHIBP(context.Background(), client, server.URL, "a-password")
	if err == nil || breached {
		t.Fatalf("oversized HIBP response must fail closed: breached=%v err=%v", breached, err)
	}
}

type failingAuditStore struct {
	*fakeAuthStore
	err error
}

func (s *failingAuditStore) WriteAuditLog(_ context.Context, _ auditEvent) error {
	return s.err
}

func TestLoginAuditFailureDoesNotLeaveSession(t *testing.T) {
	store := newFakeAuthStore()
	password := "very-strong-password-123"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if _, err := store.CreateUser(context.Background(), "alice", "alice@example.org", hash, "DEVELOPER"); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	failing := &failingAuditStore{fakeAuthStore: store, err: errors.New("audit unavailable")}
	srv := newTestAuthServer(t, failing, "", false)

	response := postJSON(t, srv.routes(), "/v1/auth/login", map[string]any{
		"identifier":   "alice",
		"password":     password,
		"clientIpHash": strings.Repeat("a", 64),
	})
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("login with unavailable audit status=%d body=%s", response.Code, response.Body.String())
	}
	if len(store.sessions) != 0 {
		t.Fatalf("session was left valid after audit failure: %d", len(store.sessions))
	}
}

func TestFailedLoginReportsAuditUnavailable(t *testing.T) {
	store := newFakeAuthStore()
	failing := &failingAuditStore{fakeAuthStore: store, err: errors.New("audit unavailable")}
	srv := newTestAuthServer(t, failing, "", false)

	response := postJSON(t, srv.routes(), "/v1/auth/login", map[string]any{
		"identifier":   "unknown",
		"password":     "wrong-password",
		"clientIpHash": strings.Repeat("a", 64),
	})
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("failed login with unavailable audit status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestRollbackAAL2Session(t *testing.T) {
	store := newFakeAuthStore()
	profile, err := store.CreateUser(context.Background(), "alice", "alice@example.org", "hash", schema.RoleDeveloper)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	srv := newTestAuthServer(t, store, "", false)

	createSession := func(token string) {
		t.Helper()
		if err := store.CreateSession(context.Background(), HashSessionToken(token, srv.signingKey), profile.UserID, profile.Role, schema.AAL2, srv.now().Add(time.Minute)); err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
	}

	t.Run("step-up ripristina AAL1", func(t *testing.T) {
		token := strings.Repeat("a", 43)
		createSession(token)
		srv.rollbackAAL2Session(context.Background(), token, profile.UserID, true)
		sess, err := store.VerifySession(context.Background(), HashSessionToken(token, srv.signingKey))
		if err != nil || sess.AAL != schema.AAL1 {
			t.Fatalf("session after rollback: sess=%+v err=%v", sess, err)
		}
	})

	t.Run("nuova sessione viene eliminata", func(t *testing.T) {
		token := strings.Repeat("b", 43)
		createSession(token)
		srv.rollbackAAL2Session(context.Background(), token, profile.UserID, false)
		if _, err := store.VerifySession(context.Background(), HashSessionToken(token, srv.signingKey)); !errors.Is(err, errNotFound) {
			t.Fatalf("new session still valid after rollback: %v", err)
		}
	})
}
