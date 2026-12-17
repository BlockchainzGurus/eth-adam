package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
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
