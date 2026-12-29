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
	"strings"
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
	Params  json.RawMessage `json:"params,omitempty"`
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

// validRPCID implementa il tipo id previsto dal contratto: stringa, intero
// o null. Gli altri tipi JSON non sono identificativi JSON-RPC validi.
func validRPCID(raw json.RawMessage) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var id any
	if err := decoder.Decode(&id); err != nil {
		return false
	}
	switch value := id.(type) {
	case nil, string:
		return true
	case json.Number:
		return !strings.ContainsAny(value.String(), ".eE")
	default:
		return false
	}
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

	// Il contratto ammette un solo oggetto JSON-RPC 2.0, senza campi
	// sconosciuti: id è obbligatorio (null è ammesso), params, se presente,
	// deve essere un array.
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.DisallowUnknownFields()
	var env rpcEnvelope
	if err := decoder.Decode(&env); err != nil {
		writeJSONRPCError(w, http.StatusBadRequest, -32600, "Malformed JSON-RPC request", nil)
		return nil, nil, false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSONRPCError(w, http.StatusBadRequest, -32600, "Malformed JSON-RPC request", nil)
		return nil, nil, false
	}
	if env.JSONRPC != "2.0" || env.Method == "" || !validRPCID(env.ID) {
		writeJSONRPCError(w, http.StatusBadRequest, -32600, "Malformed JSON-RPC request", nil)
		return nil, nil, false
	}
	if len(env.Params) > 0 {
		params := bytes.TrimSpace(env.Params)
		if len(params) == 0 || params[0] != '[' {
			writeJSONRPCError(w, http.StatusBadRequest, -32600, "Malformed JSON-RPC request", nil)
			return nil, nil, false
		}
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

// validRPCResponse verifica che la risposta sia un envelope JSON-RPC 2.0
// completo. Una risposta malformata o troncata non deve essere considerata
// valida e deve attivare il failover invece di essere relayed al client.
func validRPCResponse(body []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var envelope struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	if err := decoder.Decode(&envelope); err != nil || envelope.JSONRPC != "2.0" || !validRPCID(envelope.ID) {
		return false
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return false
	}
	if len(envelope.Result) == 0 && len(envelope.Error) == 0 {
		return false
	}
	if len(envelope.Error) > 0 {
		rawError := bytes.TrimSpace(envelope.Error)
		if len(rawError) == 0 || rawError[0] != '{' {
			return false
		}
		var rpcError struct {
			Code    *int    `json:"code"`
			Message *string `json:"message"`
		}
		if json.Unmarshal(rawError, &rpcError) != nil || rpcError.Code == nil || rpcError.Message == nil {
			return false
		}
	}
	return true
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

	// Leggo un byte oltre il limite: una risposta oversize o troncata è un
	// errore di trasporto e deve attivare il failover, non essere relayed
	// parcialmente al browser.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxRPCResponseBytes {
		return nil, errors.New("upstream RPC response exceeds size limit")
	}
	if !validRPCResponse(body) {
		return nil, errors.New("invalid upstream JSON-RPC response")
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
