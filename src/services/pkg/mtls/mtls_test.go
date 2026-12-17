package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRequireClientCN(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	guarded := RequireClientCN([]string{"oracle"}, okHandler)

	t.Run("missing TLS rejects", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/monitor/enforce", nil)
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got status %d, want 403", rec.Code)
		}
	})

	t.Run("disallowed CN rejects", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/monitor/enforce", nil)
		req.TLS = &tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{{
				{Subject: pkix.Name{CommonName: "dast-analyzer"}},
			}},
		}
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("got status %d, want 403", rec.Code)
		}
	})

	t.Run("allowed CN passes", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/monitor/enforce", nil)
		req.TLS = &tls.ConnectionState{
			VerifiedChains: [][]*x509.Certificate{{
				{Subject: pkix.Name{CommonName: "oracle"}},
			}},
		}
		rec := httptest.NewRecorder()
		guarded.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("got status %d, want 200", rec.Code)
		}
	})
}

func TestDurationEnvOrDefault(t *testing.T) {
	t.Setenv("HTTP_WRITE_TIMEOUT", "330s")
	if got := durationEnvOrDefault("HTTP_WRITE_TIMEOUT", 60*time.Second); got != 330*time.Second {
		t.Fatalf("got %v, want 330s", got)
	}

	t.Setenv("HTTP_WRITE_TIMEOUT", "invalid")
	if got := durationEnvOrDefault("HTTP_WRITE_TIMEOUT", 60*time.Second); got != 60*time.Second {
		t.Fatalf("expected fallback 60s on invalid duration, got %v", got)
	}
}
