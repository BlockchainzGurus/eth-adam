package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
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

func validateUpstreamURL(name, raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New(name + " must be a valid http(s) URL")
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

// maxRPCResponseBytes limits the upstream response buffered and relayed to the caller.
const maxRPCResponseBytes = 1 << 20

// upstreamResult is a complete upstream HTTP response, read in full before anything is sent to the caller.
type upstreamResult struct {
	status int
	body   []byte
}

// callUpstream sends payload to one upstream. The body is rebuilt from the same bytes at every attempt, so a
// retry on another node never reads an already-consumed request body. Any returned error is a transport
// error (connection, timeout, truncated response): a valid HTTP/JSON-RPC answer is always a result.
func callUpstream(ctx context.Context, client *http.Client, upstreamURL string, payload []byte) (*upstreamResult, error) {
	// #nosec G704 -- upstream URLs are validated at startup from operator-configured BESU_RPC_URL / BESU_RPC_FALLBACK_URL
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	// #nosec G704 -- same operator-configured upstream URLs, see above
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCResponseBytes))
	if err != nil {
		return nil, err
	}
	return &upstreamResult{status: resp.StatusCode, body: body}, nil
}

// newRPCProxyHandler relays allow-listed read-only JSON-RPC calls to upstreamURL. If the primary fails at
// network level (connection error, timeout, truncated response) the same request is retried, in order, on
// each fallback URL: this is safe because the allow-list contains no state-changing method. A valid answer
// from a node, including a JSON-RPC error object, is never retried and is relayed as is.
func newRPCProxyHandler(upstreamURL string, client *http.Client, fallbackURLs ...string) http.Handler {
	upstreams := append([]string{upstreamURL}, fallbackURLs...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONRPCError(w, http.StatusMethodNotAllowed, -32600, "Only POST is supported", nil)
			return
		}
		payload, env, ok := readAndValidateRPC(w, r)
		if !ok {
			return
		}

		var result *upstreamResult
		for i, upstream := range upstreams {
			res, err := callUpstream(r.Context(), client, upstream, payload)
			if err == nil {
				result = res
				break
			}
			if r.Context().Err() != nil {
				// The caller went away: nothing to answer, and no reason to bother the other nodes.
				return
			}
			// #nosec G706 -- the error text only carries the operator-configured upstream URL and the transport failure
			log.Printf("[rpc-proxy] upstream %d/%d unavailable: %v", i+1, len(upstreams), err)
		}
		if result == nil {
			writeJSONRPCError(w, http.StatusBadGateway, -32603, "Besu RPC upstream unavailable", env.ID)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(result.status)
		_, _ = w.Write(result.body)
	})
}

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8546")
	rawUpstream := mtls.EnvOrDefault("BESU_RPC_URL", "http://besu-node-1:8545")
	upstreamURL, err := validateUpstreamURL("BESU_RPC_URL", rawUpstream)
	if err != nil {
		log.Fatalf("invalid BESU_RPC_URL: %v", err)
	}
	var fallbackURLs []string
	if rawFallback := os.Getenv("BESU_RPC_FALLBACK_URL"); rawFallback != "" {
		fallbackURL, err := validateUpstreamURL("BESU_RPC_FALLBACK_URL", rawFallback)
		if err != nil {
			log.Fatalf("invalid BESU_RPC_FALLBACK_URL: %v", err)
		}
		fallbackURLs = append(fallbackURLs, fallbackURL)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	mux := http.NewServeMux()
	mux.Handle("/rpc", newRPCProxyHandler(upstreamURL, client, fallbackURLs...))

	if err := mtls.ServeService("rpc-proxy", addr, false, mux); err != nil {
		log.Fatalf("rpc-proxy exited: %v", err)
	}
}
