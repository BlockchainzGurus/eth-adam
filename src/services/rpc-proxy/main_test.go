package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRPCProxyAllowsReadOnlyMethods(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":"0x343a"}`))
	}))
	defer upstream.Close()

	handler := newRPCProxyHandler(upstream.URL, &http.Client{Timeout: 2 * time.Second})

	for _, method := range []string{
		"eth_call",
		"eth_chainId",
		"eth_blockNumber",
		"eth_getBlockByNumber",
		"eth_getCode",
		"net_version",
		"web3_clientVersion",
	} {
		body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":[]}`
		req := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("method %s returned %d, want 200", method, rec.Code)
		}
	}
}

func TestRPCProxyBlocksWriteAndAdminMethods(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("blocked method must not reach upstream")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	handler := newRPCProxyHandler(upstream.URL, &http.Client{Timeout: 2 * time.Second})

	blocked := []string{
		`{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["0x01"]}`,
		`{"jsonrpc":"2.0","id":2,"method":"qbft_getValidatorsByBlockNumber","params":["latest"]}`,
		`{"jsonrpc":"2.0","id":3,"method":"admin_peers","params":[]}`,
	}
	for _, body := range blocked {
		req := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(body))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("payload %s returned %d, want 403", body, rec.Code)
		}
	}
}

func TestRPCProxyRejectsBatchAndInvalidHTTPMethod(t *testing.T) {
	handler := newRPCProxyHandler("http://127.0.0.1:8545", &http.Client{Timeout: 2 * time.Second})

	batchReq := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(`[{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}]`))
	batchRec := httptest.NewRecorder()
	handler.ServeHTTP(batchRec, batchReq)
	if batchRec.Code != http.StatusBadRequest {
		t.Fatalf("batch returned %d, want 400", batchRec.Code)
	}

	getReq := httptest.NewRequest(http.MethodGet, "/rpc", nil)
	getRec := httptest.NewRecorder()
	handler.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET returned %d, want 405", getRec.Code)
	}
}

const chainIDRequest = `{"jsonrpc":"2.0","id":7,"method":"eth_chainId","params":[]}`

// deadUpstream returns the URL of a server that has been closed: connections to it are refused.
func deadUpstream(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	return url
}

// countingUpstream answers every call with status/body and records the hit count and the last request body.
func countingUpstream(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32, *atomic.Value) {
	t.Helper()
	var hits atomic.Int32
	var lastBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		raw, _ := io.ReadAll(r.Body)
		lastBody.Store(string(raw))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits, &lastBody
}

func doRPC(handler http.Handler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/rpc", strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestRPCProxyFailsOverOnNetworkError(t *testing.T) {
	fallback, hits, lastBody := countingUpstream(t, http.StatusOK, `{"jsonrpc":"2.0","id":7,"result":"0x343a"}`)
	handler := newRPCProxyHandler(deadUpstream(t), &http.Client{Timeout: 2 * time.Second}, fallback.URL)

	rec := doRPC(handler, chainIDRequest)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "0x343a") {
		t.Fatalf("got %d %s, want fallback answer", rec.Code, rec.Body.String())
	}
	if hits.Load() != 1 {
		t.Fatalf("fallback hit %d times, want 1", hits.Load())
	}
	// The second attempt must carry the full body again, not an already-consumed one.
	if got := lastBody.Load().(string); got != chainIDRequest {
		t.Fatalf("fallback received body %q, want %q", got, chainIDRequest)
	}
}

func TestRPCProxyFailsOverOnPrimaryTimeout(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		<-release
	}))
	defer slow.Close()
	defer close(release)
	fallback, hits, _ := countingUpstream(t, http.StatusOK, `{"jsonrpc":"2.0","id":7,"result":"0x1"}`)

	handler := newRPCProxyHandler(slow.URL, &http.Client{Timeout: 100 * time.Millisecond}, fallback.URL)
	rec := doRPC(handler, chainIDRequest)
	if rec.Code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("got %d (fallback hits %d), want 200 from the fallback", rec.Code, hits.Load())
	}
}

func TestRPCProxyDoesNotFailOverOnJSONRPCError(t *testing.T) {
	const rpcError = `{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"execution reverted"}}`
	for _, status := range []int{http.StatusOK, http.StatusInternalServerError} {
		primary, primaryHits, _ := countingUpstream(t, status, rpcError)
		fallback, fallbackHits, _ := countingUpstream(t, http.StatusOK, `{"jsonrpc":"2.0","id":7,"result":"0x1"}`)

		handler := newRPCProxyHandler(primary.URL, &http.Client{Timeout: 2 * time.Second}, fallback.URL)
		rec := doRPC(handler, chainIDRequest)

		if rec.Code != status || rec.Body.String() != rpcError {
			t.Fatalf("status %d: got %d %s, want the primary answer relayed", status, rec.Code, rec.Body.String())
		}
		if primaryHits.Load() != 1 || fallbackHits.Load() != 0 {
			t.Fatalf("status %d: primary hits %d, fallback hits %d, want 1 and 0", status, primaryHits.Load(), fallbackHits.Load())
		}
	}
}

func TestRPCProxyAllUpstreamsDown(t *testing.T) {
	handler := newRPCProxyHandler(deadUpstream(t), &http.Client{Timeout: 2 * time.Second}, deadUpstream(t))
	rec := doRPC(handler, chainIDRequest)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d, want 502", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"id":7`) || !strings.Contains(rec.Body.String(), "-32603") {
		t.Fatalf("expected JSON-RPC error carrying the request id, got %s", rec.Body.String())
	}
}

func TestRPCProxyBlockedMethodNeverReachesFallback(t *testing.T) {
	fallback, hits, _ := countingUpstream(t, http.StatusOK, `{}`)
	handler := newRPCProxyHandler(deadUpstream(t), &http.Client{Timeout: 2 * time.Second}, fallback.URL)

	rec := doRPC(handler, `{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":["0x01"]}`)
	if rec.Code != http.StatusForbidden || hits.Load() != 0 {
		t.Fatalf("got %d (fallback hits %d), want 403 and no upstream call", rec.Code, hits.Load())
	}
}

func TestValidateUpstreamURL(t *testing.T) {
	for _, ok := range []string{"http://besu-node-2:8545", "https://rpc.example:8545/path"} {
		if _, err := validateUpstreamURL("BESU_RPC_FALLBACK_URL", ok); err != nil {
			t.Fatalf("%s rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "besu-node-2:8545", "ftp://besu-node-2", "http://", "javascript:alert(1)"} {
		if _, err := validateUpstreamURL("BESU_RPC_FALLBACK_URL", bad); err == nil {
			t.Fatalf("%q accepted, want error", bad)
		}
	}
}
