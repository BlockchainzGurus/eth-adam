package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestRPCProxyRejectsInvalidEnvelopes(t *testing.T) {
	handler := newRPCProxyHandler(deadUpstream(t), &http.Client{Timeout: time.Second})
	tests := []struct {
		name string
		body string
	}{
		{name: "missing version", body: `{"id":1,"method":"eth_chainId","params":[]}`},
		{name: "wrong version", body: `{"jsonrpc":"1.0","id":1,"method":"eth_chainId","params":[]}`},
		{name: "missing id", body: `{"jsonrpc":"2.0","method":"eth_chainId","params":[]}`},
		{name: "boolean id", body: `{"jsonrpc":"2.0","id":true,"method":"eth_chainId","params":[]}`},
		{name: "fractional id", body: `{"jsonrpc":"2.0","id":1.5,"method":"eth_chainId","params":[]}`},
		{name: "object id", body: `{"jsonrpc":"2.0","id":{},"method":"eth_chainId","params":[]}`},
		{name: "unknown field", body: `{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[],"extra":true}`},
		{name: "params object", body: `{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":{}}`},
		{name: "params null", body: `{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":null}`},
		{name: "trailing object", body: `{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]} {}`},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			recorder := doRPC(handler, testCase.body)
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s, want 400", recorder.Code, recorder.Body.String())
			}
		})
	}
}

func TestRPCProxyFailsOverOnInvalidOrOversizedResponse(t *testing.T) {
	fallback, fallbackHits, _ := countingUpstream(t, http.StatusOK, `{"jsonrpc":"2.0","id":7,"result":"0x1"}`)
	tests := []struct {
		name string
		body string
	}{
		{name: "truncated JSON", body: `{"jsonrpc":"2.0","id":7,"result":`},
		{name: "oversize valid JSON", body: `{"jsonrpc":"2.0","id":7,"result":"` + strings.Repeat("x", maxRPCResponseBytes) + `"}`},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			primary, _, _ := countingUpstream(t, http.StatusOK, testCase.body)
			handler := newRPCProxyHandler(primary.URL, &http.Client{Timeout: 2 * time.Second}, fallback.URL)
			recorder := doRPC(handler, chainIDRequest)
			if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "0x1") {
				t.Fatalf("status=%d body=%s, want fallback response", recorder.Code, recorder.Body.String())
			}
		})
	}
	if fallbackHits.Load() != int32(len(tests)) {
		t.Fatalf("fallback hits=%d, want %d", fallbackHits.Load(), len(tests))
	}
}
