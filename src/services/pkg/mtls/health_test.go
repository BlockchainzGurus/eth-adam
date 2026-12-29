package mtls

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func healthzBody(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("healthz: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	return rec.Body.String()
}

func TestHealthMux(t *testing.T) {
	if got, want := healthzBody(t, HealthMux("oracle", nil, nil)), `{"status":"ok","service":"oracle"}`; got != want {
		t.Fatalf("without health: %s", got)
	}

	// Called for each request: the versions can become known after the start.
	version := ""
	mux := HealthMux("llm-analyzer", func() map[string]string {
		health := map[string]string{"rulesetHash": "abc", "status": "forged", "service": "forged"}
		if version != "" {
			health["engineVersion"] = version
		}
		return health
	}, nil)
	if got, want := healthzBody(t, mux), `{"rulesetHash":"abc","service":"llm-analyzer","status":"ok"}`; got != want {
		t.Fatalf("before the version is known: %s", got)
	}
	version = "m1"
	want := `{"engineVersion":"m1","rulesetHash":"abc","service":"llm-analyzer","status":"ok"}`
	if got := healthzBody(t, mux); got != want {
		t.Fatalf("after the version is known: %s", got)
	}
}

func TestSetWriteTimeoutDefault(t *testing.T) {
	t.Setenv("HTTP_WRITE_TIMEOUT", "")
	if err := SetWriteTimeoutDefault(210 * time.Second); err != nil {
		t.Fatal(err)
	}
	if got := NewServer(":0", nil).WriteTimeout; got != 210*time.Second {
		t.Fatalf("default: %v", got)
	}

	t.Setenv("HTTP_WRITE_TIMEOUT", "5s")
	if err := SetWriteTimeoutDefault(210 * time.Second); err != nil {
		t.Fatal(err)
	}
	if got := NewServer(":0", nil).WriteTimeout; got != 5*time.Second {
		t.Fatalf("operator value: %v", got)
	}

	// A service with long requests must not silently fall back to the shared 60 s.
	for _, bad := range []string{"210", "soon", "0s", "-1s"} {
		t.Setenv("HTTP_WRITE_TIMEOUT", bad)
		if err := SetWriteTimeoutDefault(210 * time.Second); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestServeServiceWithHealth(t *testing.T) {
	t.Setenv("HTTP_READ_TIMEOUT", "300ms")
	addr := freeAddr(t)
	var readFailed atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("POST /upload", func(_ http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		readFailed.Store(err != nil)
	})
	done := make(chan error, 1)
	go func() {
		done <- ServeServiceWithHealth("sast-analyzer", addr, false, func() map[string]string {
			return map[string]string{"engineVersion": "v1", "rulesetHash": "abc"}
		}, mux)
	}()
	waitListening(t, addr)

	resp, err := http.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if want := `{"engineVersion":"v1","rulesetHash":"abc","service":"sast-analyzer","status":"ok"}`; string(body) != want {
		t.Fatalf("healthz: %s", body)
	}

	// HTTP_READ_TIMEOUT: a body that never ends is cut.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(conn, strings.NewReader("POST /upload HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 10\r\n\r\nab")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(conn); err != nil {
		t.Fatalf("the server did not close the slow request: %v", err)
	}
	if !readFailed.Load() {
		t.Fatal("the read of the slow body did not fail")
	}

	// The server is listening, so its signal handler is installed.
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("no shutdown on SIGTERM")
	}
}
