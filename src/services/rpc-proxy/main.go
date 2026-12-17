package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"time"

	"eth-adam/services/pkg/mtls"
)

const maxRPCBodyBytes = 16 << 10

var allowedRPCMethods = map[string]bool{
	"eth_call":             true,
	"eth_chainId":          true,
	"eth_blockNumber":      true,
	"eth_getBlockByNumber": true,
	"eth_getCode":          true,
	"net_version":          true,
	"web3_clientVersion":   true,
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	ID      json.RawMessage `json:"id"`
}

func validateUpstreamURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("BESU_RPC_URL must be a valid http(s) URL")
	}
	return u.String(), nil
}

func writeJSONRPCError(w http.ResponseWriter, status, code int, msg string, id json.RawMessage) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	resp := map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	}
	if len(id) > 0 {
		resp["id"] = id
	} else {
		resp["id"] = nil
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func readAndValidateRPC(w http.ResponseWriter, r *http.Request) ([]byte, *rpcEnvelope, bool) {
	limited := http.MaxBytesReader(w, r.Body, maxRPCBodyBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		writeJSONRPCError(w, http.StatusBadRequest, -32600, "Invalid or oversized JSON-RPC request", nil)
		return nil, nil, false
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		writeJSONRPCError(w, http.StatusBadRequest, -32600, "Batch or non-object JSON-RPC requests are not allowed", nil)
		return nil, nil, false
	}

	var env rpcEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil || env.Method == "" {
		writeJSONRPCError(w, http.StatusBadRequest, -32600, "Malformed JSON-RPC request", nil)
		return nil, nil, false
	}

	if !allowedRPCMethods[env.Method] {
		writeJSONRPCError(w, http.StatusForbidden, -32601, "RPC method not allowed on read-only endpoint", env.ID)
		return nil, nil, false
	}
	return trimmed, &env, true
}

func newRPCProxyHandler(upstreamURL string, client *http.Client) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONRPCError(w, http.StatusMethodNotAllowed, -32600, "Only POST is supported", nil)
			return
		}
		payload, env, ok := readAndValidateRPC(w, r)
		if !ok {
			return
		}

		upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstreamURL, bytes.NewReader(payload))
		if err != nil {
			writeJSONRPCError(w, http.StatusBadGateway, -32603, "Failed to construct upstream request", env.ID)
			return
		}
		upReq.Header.Set("Content-Type", "application/json")

		// #nosec G704 -- upstreamURL is validated at startup from operator-configured BESU_RPC_URL
		resp, err := client.Do(upReq)
		if err != nil {
			writeJSONRPCError(w, http.StatusBadGateway, -32603, "Besu RPC upstream unavailable", env.ID)
			return
		}
		defer func() { _ = resp.Body.Close() }()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
	})
}

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8546")
	rawUpstream := mtls.EnvOrDefault("BESU_RPC_URL", "http://besu-node-1:8545")
	upstreamURL, err := validateUpstreamURL(rawUpstream)
	if err != nil {
		log.Fatalf("invalid BESU_RPC_URL: %v", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	mux := http.NewServeMux()
	mux.Handle("/rpc", newRPCProxyHandler(upstreamURL, client))

	if err := mtls.ServeService("rpc-proxy", addr, false, mux); err != nil {
		log.Fatalf("rpc-proxy exited: %v", err)
	}
}
