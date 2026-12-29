package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"eth-adam/services/pkg/schema"
)

type mockBesuNode struct {
	mu                sync.Mutex
	nonce             uint64
	failSendTransport bool
	sendAlreadyKnown  bool
	revertOnEstimate  bool
	neverMine         bool
	calls             int
	rawTxs            []string
	mined             map[string]bool

	down         bool
	hang         chan struct{}
	pendingAhead uint64
	records      map[common.Hash]mockRecord
	logs         []mockLog
	head         uint64
	maxLogSpan   uint64
	callRevert   string
	callResult   string
	afterRPC     func(method string)
	// gate runs before the node state is locked, so it may block one request only.
	gate          func(method string)
	sendError     string
	revertReceipt bool
	failNonce     bool
}

func newMockBesuNode() (*mockBesuNode, *httptest.Server) {
	node := &mockBesuNode{mined: make(map[string]bool)}
	srv := httptest.NewServer(http.HandlerFunc(node.serveRPC))
	return node, srv
}

func (n *mockBesuNode) serveRPC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	if n.hang != nil {
		<-n.hang
		return
	}

	if n.gate != nil {
		n.gate(req.Method)
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls++
	if n.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if n.afterRPC != nil {
		defer n.afterRPC(req.Method)
	}

	switch req.Method {
	case "eth_chainId":
		writeRPCResult(w, req.ID, "0x343a")
	case "eth_getTransactionCount":
		if n.failNonce {
			writeRPCError(w, req.ID, -32000, "nonce unavailable")
			return
		}
		n.handleGetNonce(w, req.ID, req.Params)
	case "eth_call":
		n.handleCall(w, req.ID, req.Params)
	case "eth_getLogs":
		n.handleGetLogs(w, req.ID, req.Params)
	case "eth_blockNumber":
		writeRPCResult(w, req.ID, hexutil.EncodeUint64(n.head))
	case "eth_estimateGas":
		if n.revertOnEstimate {
			writeRPCError(w, req.ID, -32000, "execution reverted: InvalidZKProof")
			return
		}
		writeRPCResult(w, req.ID, "0x493e0")
	case "eth_sendRawTransaction":
		n.handleSendRawTx(w, req.ID, req.Params)
	case "eth_getTransactionReceipt":
		n.handleGetReceipt(w, req.ID, req.Params)
	default:
		writeRPCError(w, req.ID, -32601, "method not found")
	}
}

func (n *mockBesuNode) handleSendRawTx(
	w http.ResponseWriter,
	id json.RawMessage,
	params []json.RawMessage,
) {
	var rawHex string
	if len(params) == 0 || json.Unmarshal(params[0], &rawHex) != nil {
		writeRPCError(w, id, -32602, "invalid params")
		return
	}
	n.rawTxs = append(n.rawTxs, rawHex)

	var tx types.Transaction
	if err := tx.UnmarshalBinary(common.FromHex(rawHex)); err != nil {
		writeRPCError(w, id, -32602, "invalid raw tx")
		return
	}
	txHash := strings.ToLower(tx.Hash().Hex())

	if n.failSendTransport {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if n.sendError != "" {
		writeRPCError(w, id, -32000, n.sendError)
		return
	}
	if n.sendAlreadyKnown {
		n.mined[txHash] = true
		writeRPCError(w, id, -32000, "already known")
		return
	}
	if n.neverMine {
		writeRPCResult(w, id, txHash)
		return
	}
	n.mined[txHash] = true
	n.nonce++
	writeRPCResult(w, id, txHash)
}

func (n *mockBesuNode) handleGetReceipt(
	w http.ResponseWriter,
	id json.RawMessage,
	params []json.RawMessage,
) {
	var txHash string
	if len(params) == 0 || json.Unmarshal(params[0], &txHash) != nil {
		writeRPCError(w, id, -32602, "invalid params")
		return
	}
	key := strings.ToLower(txHash)
	if !n.mined[key] {
		writeRPCResult(w, id, nil)
		return
	}
	status := "0x1"
	if n.revertReceipt {
		status = "0x0"
	}
	receipt := map[string]any{
		"type":              "0x0",
		"status":            status,
		"cumulativeGasUsed": "0x5208",
		"logsBloom":         "0x" + strings.Repeat("00", 256),
		"logs":              []any{},
		"transactionHash":   key,
		"gasUsed":           "0x5208",
		"blockHash":         "0x" + strings.Repeat("11", 32),
		"blockNumber":       "0x1",
		"transactionIndex":  "0x0",
	}
	writeRPCResult(w, id, receipt)
}

func writeRPCResult(w http.ResponseWriter, id json.RawMessage, res any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  res,
	})
}

func writeRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": msg},
	})
}

func generateTestAccount(t *testing.T) (string, common.Address) {
	t.Helper()
	key, err := ethcrypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	hexKey := "0x" + hex.EncodeToString(ethcrypto.FromECDSA(key))
	return hexKey, ethcrypto.PubkeyToAddress(key.PublicKey)
}

func recoverRawTxSender(t *testing.T, rawHex string) common.Address {
	t.Helper()
	var tx types.Transaction
	if err := tx.UnmarshalBinary(common.FromHex(rawHex)); err != nil {
		t.Fatalf("unmarshal raw tx: %v", err)
	}
	signer := types.LatestSignerForChainID(big.NewInt(13370))
	sender, err := types.Sender(signer, &tx)
	if err != nil {
		t.Fatalf("recover tx sender: %v", err)
	}
	return sender
}

func newTestBesuClient(
	t *testing.T,
	primaryURL, fallbackURL string,
) (*besuChainClient, common.Address, common.Address) {
	t.Helper()
	oracleKey, oracleAddr := generateTestAccount(t)
	revokerKey, revokerAddr := generateTestAccount(t)
	client, err := newBesuChainClient(context.Background(), besuConfig{
		PrimaryURL:    primaryURL,
		FallbackURL:   fallbackURL,
		RegistryAddr:  "0x1111111111111111111111111111111111111111",
		OraclePrivKey: oracleKey,
		RevokerKey:    revokerKey,
		RPCTimeout:    2 * time.Second,
		PollInterval:  10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("newBesuChainClient: %v", err)
	}
	t.Cleanup(client.Close)
	client.oracle.uncertainAt = time.Time{} // not a restart
	return client, oracleAddr, revokerAddr
}

func TestBesuChainClientConfigValidation(t *testing.T) {
	oracleKey, _ := generateTestAccount(t)
	revokerKey, _ := generateTestAccount(t)

	t.Run("zero registry address", func(t *testing.T) {
		_, err := newBesuChainClient(context.Background(), besuConfig{
			PrimaryURL:    "http://127.0.0.1:8545",
			RegistryAddr:  zeroEVMAddress,
			OraclePrivKey: oracleKey,
			RevokerKey:    revokerKey,
		})
		if err == nil {
			t.Fatal("expected error for zero registry address")
		}
	})

	t.Run("distinct oracle and revoker keys required", func(t *testing.T) {
		_, err := newBesuChainClient(context.Background(), besuConfig{
			PrimaryURL:    "http://127.0.0.1:8545",
			RegistryAddr:  "0x1111111111111111111111111111111111111111",
			OraclePrivKey: oracleKey,
			RevokerKey:    oracleKey,
		})
		if err == nil {
			t.Fatal("expected error when oracle and revoker share key")
		}
	})
}

func TestBesuChainClientRegisterAndRevoke(t *testing.T) {
	primary, primarySrv := newMockBesuNode()
	defer primarySrv.Close()

	client, oracleAddr, revokerAddr := newTestBesuClient(t, primarySrv.URL, "")
	req, _, _ := setupMonitorFixture(t)

	txHash, err := client.RegisterCertificate(context.Background(), req)
	if err != nil {
		t.Fatalf("RegisterCertificate failed: %v", err)
	}
	if !strings.HasPrefix(txHash, "0x") || len(txHash) != 66 {
		t.Fatalf("unexpected txHash: %q", txHash)
	}

	revTxHash, err := client.RevokeCertificate(
		context.Background(),
		req.CertHashSHA256,
		"CVE critica rilevata",
	)
	if err != nil {
		t.Fatalf("RevokeCertificate failed: %v", err)
	}
	if !strings.HasPrefix(revTxHash, "0x") || len(revTxHash) != 66 {
		t.Fatalf("unexpected revocation txHash: %q", revTxHash)
	}

	primary.mu.Lock()
	defer primary.mu.Unlock()
	if len(primary.rawTxs) != 2 {
		t.Fatalf("expected 2 txs, got %d", len(primary.rawTxs))
	}
	if got := recoverRawTxSender(t, primary.rawTxs[0]); got != oracleAddr {
		t.Fatalf("register signed by %s, want oracle %s", got, oracleAddr)
	}
	if got := recoverRawTxSender(t, primary.rawTxs[1]); got != revokerAddr {
		t.Fatalf("revoke signed by %s, want revoker %s", got, revokerAddr)
	}
}

func TestBesuChainClientFailoverResendsSameSignedTx(t *testing.T) {
	primary, primarySrv := newMockBesuNode()
	defer primarySrv.Close()
	primary.failSendTransport = true

	fallback, fallbackSrv := newMockBesuNode()
	defer fallbackSrv.Close()

	client, _, _ := newTestBesuClient(t, primarySrv.URL, fallbackSrv.URL)
	req, _, _ := setupMonitorFixture(t)

	txHash, err := client.RegisterCertificate(context.Background(), req)
	if err != nil {
		t.Fatalf("expected failover to succeed, got: %v", err)
	}
	if txHash == "" {
		t.Fatal("expected non-empty txHash")
	}

	primary.mu.Lock()
	fallback.mu.Lock()
	defer primary.mu.Unlock()
	defer fallback.mu.Unlock()

	if len(primary.rawTxs) != 1 || len(fallback.rawTxs) != 1 {
		t.Fatalf("expected 1 tx on each node, got primary=%d fallback=%d",
			len(primary.rawTxs), len(fallback.rawTxs))
	}
	if primary.rawTxs[0] != fallback.rawTxs[0] {
		t.Fatal("failover re-signed tx instead of resending identical bytes")
	}
}

func TestBesuChainClientFailoverAlreadyKnown(t *testing.T) {
	primary, primarySrv := newMockBesuNode()
	defer primarySrv.Close()
	primary.failSendTransport = true

	fallback, fallbackSrv := newMockBesuNode()
	defer fallbackSrv.Close()
	fallback.sendAlreadyKnown = true

	client, _, _ := newTestBesuClient(t, primarySrv.URL, fallbackSrv.URL)
	req, _, _ := setupMonitorFixture(t)

	if _, err := client.RegisterCertificate(context.Background(), req); err != nil {
		t.Fatalf("expected already-known failover recovery, got: %v", err)
	}
}

func TestBesuChainClientNoFailoverOnEVMRevert(t *testing.T) {
	primary, primarySrv := newMockBesuNode()
	defer primarySrv.Close()
	primary.revertOnEstimate = true

	fallback, fallbackSrv := newMockBesuNode()
	defer fallbackSrv.Close()

	client, _, _ := newTestBesuClient(t, primarySrv.URL, fallbackSrv.URL)
	req, _, _ := setupMonitorFixture(t)

	if _, err := client.RegisterCertificate(context.Background(), req); err == nil {
		t.Fatal("expected error on EVM revert")
	}
	fallback.mu.Lock()
	defer fallback.mu.Unlock()
	if fallback.calls != 0 {
		t.Fatalf("fallback must not be called on EVM revert, got %d calls", fallback.calls)
	}
}

func TestBesuChainClientSubmitTimeoutReleasesMutex(t *testing.T) {
	primary, primarySrv := newMockBesuNode()
	defer primarySrv.Close()
	primary.neverMine = true

	oracleKey, _ := generateTestAccount(t)
	revokerKey, _ := generateTestAccount(t)
	client, err := newBesuChainClient(context.Background(), besuConfig{
		PrimaryURL:      primarySrv.URL,
		RegistryAddr:    "0x1111111111111111111111111111111111111111",
		OraclePrivKey:   oracleKey,
		RevokerKey:      revokerKey,
		RPCTimeout:      1 * time.Second,
		PollInterval:    10 * time.Millisecond,
		TxSubmitTimeout: 80 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("newBesuChainClient: %v", err)
	}
	defer client.Close()

	req, _, _ := setupMonitorFixture(t)
	start := time.Now()
	_, err = client.RegisterCertificate(context.Background(), req)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on unmined tx, got: %v", err)
	}
	if elapsed >= time.Second {
		t.Fatalf("expected timeout in < 1s, took %s", elapsed)
	}

	primary.mu.Lock()
	primary.neverMine = false
	primary.mu.Unlock()

	txHash, err := client.RegisterCertificate(context.Background(), req)
	if err != nil {
		t.Fatalf("expected subsequent tx to succeed after mutex release, got: %v", err)
	}
	if !strings.HasPrefix(txHash, "0x") || len(txHash) != 66 {
		t.Fatalf("unexpected txHash: %q", txHash)
	}
}

type fakeChainSubmitter struct {
	status       schema.MonitorCertificateStatus
	statusErr    error
	statusCall   int
	registerHash string
	registerErr  error
	revokeHash   string
	revokeErr    error
	registerCall int
	revokeCall   int
}

func (f *fakeChainSubmitter) RegisterCertificate(
	_ context.Context,
	_ schema.MonitorEnforceRequest,
) (string, error) {
	f.registerCall++
	return f.registerHash, f.registerErr
}

func (f *fakeChainSubmitter) RevokeCertificate(
	_ context.Context,
	_, _ string,
) (string, error) {
	f.revokeCall++
	return f.revokeHash, f.revokeErr
}

func (f *fakeChainSubmitter) CertificateStatus(
	_ context.Context,
	_ string,
) (schema.MonitorCertificateStatus, error) {
	f.statusCall++
	return f.status, f.statusErr
}

func TestMonitorHandlersEnforceAndRevoke(t *testing.T) {
	validTx := "0x" + strings.Repeat("ab", 32)

	t.Run("enforce valid returns 200 and txHash", func(t *testing.T) {
		reqObj, pubKeys, now := setupMonitorFixture(t)
		fake := &fakeChainSubmitter{registerHash: validTx}
		srv := &monitorServer{
			pubKeys:         pubKeys,
			analysisTimeout: 5 * time.Minute,
			chain:           fake,
			nowFn:           func() time.Time { return now },
		}
		body, _ := json.Marshal(reqObj)
		r := httptest.NewRequest(http.MethodPost, "/v1/monitor/enforce", bytes.NewReader(body))
		w := httptest.NewRecorder()
		newMonitorMux(false, srv).ServeHTTP(w, r)

		if w.Code != http.StatusOK {
			t.Fatalf("got status %d, want 200", w.Code)
		}
		var resp map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp["decision"] != "ALLOW_ANCHOR" || resp["txHash"] != validTx {
			t.Fatalf("unexpected response: %+v", resp)
		}
	})

	t.Run("enforce blocks timeout guarantee violation", func(t *testing.T) {
		reqObj, pubKeys, now := setupMonitorFixture(t)
		reqObj.Job.CreatedAt = now.Add(-10 * time.Minute)
		fake := &fakeChainSubmitter{registerHash: validTx}
		srv := &monitorServer{
			pubKeys:         pubKeys,
			analysisTimeout: 5 * time.Minute,
			chain:           fake,
			nowFn:           func() time.Time { return now },
		}
		body, _ := json.Marshal(reqObj)
		r := httptest.NewRequest(http.MethodPost, "/v1/monitor/enforce", bytes.NewReader(body))
		w := httptest.NewRecorder()
		newMonitorMux(false, srv).ServeHTTP(w, r)

		if w.Code != http.StatusPreconditionFailed || fake.registerCall != 0 {
			t.Fatalf("got status=%d calls=%d, want 412 and 0 calls", w.Code, fake.registerCall)
		}
	})

	t.Run("enforce returns 502 on chain error", func(t *testing.T) {
		reqObj, pubKeys, now := setupMonitorFixture(t)
		fake := &fakeChainSubmitter{registerErr: errors.New("besu down")}
		srv := &monitorServer{
			pubKeys:         pubKeys,
			analysisTimeout: 5 * time.Minute,
			chain:           fake,
			nowFn:           func() time.Time { return now },
		}
		body, _ := json.Marshal(reqObj)
		r := httptest.NewRequest(http.MethodPost, "/v1/monitor/enforce", bytes.NewReader(body))
		w := httptest.NewRecorder()
		newMonitorMux(false, srv).ServeHTTP(w, r)

		if w.Code != http.StatusBadGateway {
			t.Fatalf("got status %d, want 502", w.Code)
		}
	})

	t.Run("revoke valid returns 200", func(t *testing.T) {
		reqObj, pubKeys, now := setupMonitorFixture(t)
		fake := &fakeChainSubmitter{revokeHash: validTx}
		srv := &monitorServer{
			pubKeys:         pubKeys,
			analysisTimeout: 5 * time.Minute,
			chain:           fake,
			nowFn:           func() time.Time { return now },
		}
		payload := map[string]string{
			"certHash":  reqObj.CertHashSHA256,
			"reason":    "Vulnerabilita critica",
			"revokedBy": "00000000-0000-0000-0000-000000000001",
		}
		body, _ := json.Marshal(payload)
		r := httptest.NewRequest(http.MethodPost, "/v1/monitor/revoke", bytes.NewReader(body))
		w := httptest.NewRecorder()
		newMonitorMux(false, srv).ServeHTTP(w, r)

		if w.Code != http.StatusOK || fake.revokeCall != 1 {
			t.Fatalf("got status=%d calls=%d, want 200 and 1 call", w.Code, fake.revokeCall)
		}
	})

	t.Run("revoke rejects unsafe reason", func(t *testing.T) {
		reqObj, pubKeys, now := setupMonitorFixture(t)
		fake := &fakeChainSubmitter{revokeHash: validTx}
		srv := &monitorServer{
			pubKeys:         pubKeys,
			analysisTimeout: 5 * time.Minute,
			chain:           fake,
			nowFn:           func() time.Time { return now },
		}
		payload := map[string]string{
			"certHash": reqObj.CertHashSHA256,
			"reason":   "ab",
		}
		body, _ := json.Marshal(payload)
		r := httptest.NewRequest(http.MethodPost, "/v1/monitor/revoke", bytes.NewReader(body))
		w := httptest.NewRecorder()
		newMonitorMux(false, srv).ServeHTTP(w, r)

		if w.Code != http.StatusBadRequest || fake.revokeCall != 0 {
			t.Fatalf("got status=%d calls=%d, want 400 and 0 calls", w.Code, fake.revokeCall)
		}
	})
}

func TestMonitorRevokeReasonCountsCharacters(t *testing.T) {
	for _, tc := range []struct {
		reason    string
		wantCode  int
		wantCalls int
	}{
		{strings.Repeat("è", 200), http.StatusOK, 1},
		{strings.Repeat("è", 201), http.StatusBadRequest, 0},
		{"èè", http.StatusBadRequest, 0},
	} {
		reqObj, pubKeys, now := setupMonitorFixture(t)
		fake := &fakeChainSubmitter{revokeHash: "0x" + strings.Repeat("ab", 32)}
		srv := &monitorServer{pubKeys: pubKeys, analysisTimeout: 5 * time.Minute, chain: fake, nowFn: func() time.Time { return now }}
		body, _ := json.Marshal(map[string]string{
			"certHash":  reqObj.CertHashSHA256,
			"reason":    tc.reason,
			"revokedBy": "00000000-0000-0000-0000-000000000001",
		})
		w := httptest.NewRecorder()
		newMonitorMux(false, srv).ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/monitor/revoke", bytes.NewReader(body)))
		if w.Code != tc.wantCode || fake.revokeCall != tc.wantCalls {
			t.Errorf("%d characters: status=%d calls=%d, want %d and %d",
				len([]rune(tc.reason)), w.Code, fake.revokeCall, tc.wantCode, tc.wantCalls)
		}
	}
}

func TestMonitorDecoderIsStrict(t *testing.T) {
	reqObj, pubKeys, now := setupMonitorFixture(t)
	enforce, err := json.Marshal(reqObj)
	if err != nil {
		t.Fatalf("encode enforce request: %v", err)
	}
	revoke, err := json.Marshal(map[string]string{
		"certHash":  reqObj.CertHashSHA256,
		"reason":    "Vulnerabilita critica",
		"revokedBy": "00000000-0000-0000-0000-000000000001",
	})
	if err != nil {
		t.Fatalf("encode revoke request: %v", err)
	}

	for path, valid := range map[string]string{
		"/v1/monitor/enforce": string(enforce),
		"/v1/monitor/revoke":  string(revoke),
	} {
		for name, body := range map[string]string{
			"unknown field":   `{"extra":1,` + valid[1:],
			"trailing value":  valid + `{}`,
			"trailing symbol": valid + `}`,
		} {
			t.Run(path+" "+name, func(t *testing.T) {
				fake := &fakeChainSubmitter{}
				srv := &monitorServer{
					pubKeys:         pubKeys,
					analysisTimeout: 5 * time.Minute,
					chain:           fake,
					nowFn:           func() time.Time { return now },
				}
				w := httptest.NewRecorder()
				r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
				newMonitorMux(false, srv).ServeHTTP(w, r)

				if w.Code != http.StatusBadRequest || fake.registerCall+fake.revokeCall != 0 {
					t.Fatalf("got status=%d calls=%d, want 400 and 0",
						w.Code, fake.registerCall+fake.revokeCall)
				}
			})
		}
	}
}

func TestDefaultAnalysisTimeout(t *testing.T) {
	t.Setenv("MONITOR_ANALYSIS_TIMEOUT", "")
	if got := resolveAnalysisTimeout(); got != 900*time.Second {
		t.Fatalf("got %s, want 900s", got)
	}
}
