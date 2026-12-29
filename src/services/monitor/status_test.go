package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"

	"eth-adam/services/pkg/schema"
)

var (
	testCertHash   = strings.Repeat("c1", 32)
	testRegisterTx = common.HexToHash(strings.Repeat("a1", 32))
	testRevokeTx   = common.HexToHash(strings.Repeat("b2", 32))
)

type mockRecord struct {
	revoked bool
}

type mockLog struct {
	block  uint64
	topic  common.Hash
	cert   common.Hash
	tx     common.Hash
	reason string
}

func selector(signature string) []byte {
	return ethcrypto.Keccak256([]byte(signature))[:4]
}

var (
	registeredTopic = ethcrypto.Keccak256Hash([]byte(
		"CertificateRegistered(bytes32,bytes32,bytes32,bytes32,address,uint64,uint64)"))
	revokedTopic = ethcrypto.Keccak256Hash([]byte("CertificateRevoked(bytes32,address,string)"))
)

func (n *mockBesuNode) handleGetNonce(w http.ResponseWriter, id json.RawMessage, params []json.RawMessage) {
	nonce := n.nonce
	var tag string
	if len(params) == 2 && json.Unmarshal(params[1], &tag) == nil && tag == "pending" {
		nonce += n.pendingAhead
	}
	writeRPCResult(w, id, hexutil.EncodeUint64(nonce))
}

func (n *mockBesuNode) handleCall(w http.ResponseWriter, id json.RawMessage, params []json.RawMessage) {
	var msg struct {
		Input hexutil.Bytes `json:"input"`
		Data  hexutil.Bytes `json:"data"`
	}
	if len(params) == 0 || json.Unmarshal(params[0], &msg) != nil {
		writeRPCError(w, id, -32602, "invalid params")
		return
	}
	calldata := slices.Concat(msg.Input, msg.Data)
	if len(calldata) != 36 || string(calldata[:4]) != string(selector("getCertificate(bytes32)")) {
		writeRPCError(w, id, -32602, "unexpected call")
		return
	}
	certHash := common.BytesToHash(calldata[4:])
	if n.callResult != "" {
		writeRPCResult(w, id, n.callResult)
		return
	}
	record, ok := n.records[certHash]
	if n.callRevert != "" || !ok {
		data := n.callRevert
		if data == "" {
			data = hexutil.Encode(append(selector("CertificateNotFound(bytes32)"), certHash.Bytes()...))
		}
		writeRevert(w, id, data)
		return
	}
	word := func(v byte) []byte { return common.BytesToHash([]byte{v}).Bytes() }
	revoked := byte(0)
	if record.revoked {
		revoked = 1
	}
	out := slices.Concat(certHash.Bytes(), word(2), word(3), word(4), word(5), word(6), word(7),
		word(revoked), word(1))
	writeRPCResult(w, id, hexutil.Encode(out))
}

func writeRevert(w http.ResponseWriter, id json.RawMessage, data string) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": 3, "message": "Execution reverted", "data": data},
	})
}

func (n *mockBesuNode) handleGetLogs(w http.ResponseWriter, id json.RawMessage, params []json.RawMessage) {
	var query struct {
		FromBlock hexutil.Uint64  `json:"fromBlock"`
		ToBlock   hexutil.Uint64  `json:"toBlock"`
		Topics    [][]common.Hash `json:"topics"`
	}
	if len(params) == 0 || json.Unmarshal(params[0], &query) != nil || len(query.Topics) != 2 {
		writeRPCError(w, id, -32602, "invalid params")
		return
	}
	span := uint64(query.ToBlock-query.FromBlock) + 1
	n.maxLogSpan = max(n.maxLogSpan, span)
	if span > 5000 {
		writeRPCError(w, id, -32005, "Requested range exceeds maximum range limit")
		return
	}
	found := []any{}
	for _, l := range n.logs {
		if l.block < uint64(query.FromBlock) || l.block > uint64(query.ToBlock) ||
			!slices.Contains(query.Topics[0], l.topic) || !slices.Contains(query.Topics[1], l.cert) {
			continue
		}
		data := []byte{}
		if l.topic == revokedTopic {
			stringType, _ := abi.NewType("string", "", nil)
			data, _ = abi.Arguments{{Type: stringType}}.Pack(l.reason)
		}
		found = append(found, map[string]any{
			"address":          "0x1111111111111111111111111111111111111111",
			"topics":           []common.Hash{l.topic, l.cert},
			"data":             hexutil.Encode(data),
			"blockNumber":      hexutil.EncodeUint64(l.block),
			"transactionHash":  l.tx,
			"transactionIndex": "0x0",
			"blockHash":        common.HexToHash("0x11"),
			"logIndex":         "0x0",
			"removed":          false,
		})
	}
	writeRPCResult(w, id, found)
}

// register puts the test certificate on the mock chain; the caller holds n.mu or has no traffic yet.
func (n *mockBesuNode) register(block uint64) {
	cert := common.HexToHash(testCertHash)
	n.records = map[common.Hash]mockRecord{cert: {}}
	n.logs = append(n.logs, mockLog{block: block, topic: registeredTopic, cert: cert, tx: testRegisterTx})
	n.head = max(n.head, block)
}

func (n *mockBesuNode) revoke(block uint64, reason string) {
	cert := common.HexToHash(testCertHash)
	n.records[cert] = mockRecord{revoked: true}
	n.logs = append(n.logs, mockLog{block: block, topic: revokedTopic, cert: cert, tx: testRevokeTx, reason: reason})
	n.head = max(n.head, block)
}

func newStatusFixture(t *testing.T) (*besuChainClient, *mockBesuNode, *mockBesuNode) {
	t.Helper()
	primary, primarySrv := newMockBesuNode()
	t.Cleanup(primarySrv.Close)
	fallback, fallbackSrv := newMockBesuNode()
	t.Cleanup(fallbackSrv.Close)
	client, _, _ := newTestBesuClient(t, primarySrv.URL, fallbackSrv.URL)
	return client, primary, fallback
}

func mustStatus(t *testing.T, client *besuChainClient) schema.MonitorCertificateStatus {
	t.Helper()
	got, err := client.CertificateStatus(context.Background(), testCertHash)
	if err != nil {
		t.Fatalf("CertificateStatus: %v", err)
	}
	return got
}

func registeredStatus() schema.MonitorCertificateStatus {
	return schema.MonitorCertificateStatus{Status: schema.AnchorRegistered, TxHash: testRegisterTx.Hex()}
}

func TestCertificateStatusRegistered(t *testing.T) {
	client, primary, fallback := newStatusFixture(t)
	primary.register(10)
	fallback.register(10)

	if got := mustStatus(t, client); got != registeredStatus() {
		t.Fatalf("got %+v, want %+v", got, registeredStatus())
	}
}

func TestCertificateStatusRevoked(t *testing.T) {
	want := registeredStatus()
	want.Revoked = true
	want.RevocationTxHash = testRevokeTx.Hex()
	want.RevocationReason = "CVE critica rilevata"

	cases := map[string]uint64{"same chunk": 20, "later chunk": 12_000}
	for name, block := range cases {
		t.Run(name, func(t *testing.T) {
			client, primary, fallback := newStatusFixture(t)
			for _, node := range []*mockBesuNode{primary, fallback} {
				node.register(10)
				node.revoke(block, want.RevocationReason)
			}
			if got := mustStatus(t, client); got != want {
				t.Fatalf("got %+v, want %+v", got, want)
			}
		})
	}

	t.Run("primary behind on the revocation", func(t *testing.T) {
		client, primary, fallback := newStatusFixture(t)
		primary.register(10)
		fallback.register(10)
		fallback.revoke(20, want.RevocationReason)
		if got := mustStatus(t, client); got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	})
}

func TestCertificateStatusMissingLogIsError(t *testing.T) {
	cases := map[string]func(*mockBesuNode){
		"registration": func(n *mockBesuNode) { n.register(10); n.logs = nil },
		"revocation":   func(n *mockBesuNode) { n.register(10); n.revoke(20, "x"); n.logs = n.logs[:1] },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			client, primary, fallback := newStatusFixture(t)
			setup(primary)
			setup(fallback)
			if got, err := client.CertificateStatus(context.Background(), testCertHash); err == nil {
				t.Fatalf("expected error, got %+v", got)
			}
		})
	}
}

func TestCertificateStatusAbsent(t *testing.T) {
	client, _, _ := newStatusFixture(t)

	if got := mustStatus(t, client); got != (schema.MonitorCertificateStatus{Status: schema.AnchorAbsent}) {
		t.Fatalf("got %+v, want ABSENT", got)
	}
}

func TestCertificateStatusPendingNonce(t *testing.T) {
	for name, index := range map[string]int{"primary": 0, "fallback": 1} {
		t.Run(name, func(t *testing.T) {
			client, primary, fallback := newStatusFixture(t)
			[]*mockBesuNode{primary, fallback}[index].pendingAhead = 1
			if got := mustStatus(t, client); got.Status != schema.AnchorPending {
				t.Fatalf("got %s, want PENDING", got.Status)
			}
		})
	}
}

func TestCertificateStatusSignerBusy(t *testing.T) {
	client, primary, fallback := newStatusFixture(t)
	client.oracle.mu.Lock()
	defer client.oracle.mu.Unlock()

	if got := mustStatus(t, client); got.Status != schema.AnchorPending {
		t.Fatalf("got %s, want PENDING", got.Status)
	}

	primary.mu.Lock()
	primary.register(10)
	primary.mu.Unlock()
	fallback.mu.Lock()
	fallback.register(10)
	fallback.mu.Unlock()
	if got := mustStatus(t, client); got != registeredStatus() {
		t.Fatalf("got %+v, want %+v", got, registeredStatus())
	}
}

func TestCertificateStatusHoldsSignerLock(t *testing.T) {
	client, primary, _ := newStatusFixture(t)
	var free bool
	primary.afterRPC = func(method string) {
		if method == "eth_call" && client.oracle.mu.TryLock() {
			free = true
			client.oracle.mu.Unlock()
		}
	}
	mustStatus(t, client)

	primary.mu.Lock()
	defer primary.mu.Unlock()
	if free {
		t.Fatal("a submission could start during the check")
	}
	if !client.oracle.mu.TryLock() {
		t.Fatal("signer lock not released")
	}
	client.oracle.mu.Unlock()
}

func TestCertificateStatusOneNodeDown(t *testing.T) {
	t.Run("absent on the other", func(t *testing.T) {
		client, primary, _ := newStatusFixture(t)
		primary.down = true
		if got := mustStatus(t, client); got.Status != schema.AnchorPending {
			t.Fatalf("got %s, want PENDING", got.Status)
		}
	})

	t.Run("present on the other", func(t *testing.T) {
		client, primary, fallback := newStatusFixture(t)
		primary.down = true
		fallback.register(10)
		if got := mustStatus(t, client); got != registeredStatus() {
			t.Fatalf("got %+v, want %+v", got, registeredStatus())
		}
	})

	t.Run("hung node does not starve the other", func(t *testing.T) {
		primary, primarySrv := newMockBesuNode()
		primary.hang = make(chan struct{})
		t.Cleanup(primarySrv.Close)
		t.Cleanup(func() { close(primary.hang) })
		fallback, fallbackSrv := newMockBesuNode()
		t.Cleanup(fallbackSrv.Close)
		fallback.register(10)
		client, _, _ := newTestBesuClient(t, primarySrv.URL, fallbackSrv.URL)
		client.statusTimeout = time.Second

		if got := mustStatus(t, client); got != registeredStatus() {
			t.Fatalf("got %+v, want %+v", got, registeredStatus())
		}
	})
}

func TestCertificateStatusAllNodesDown(t *testing.T) {
	client, primary, fallback := newStatusFixture(t)
	primary.down = true
	fallback.down = true

	if got, err := client.CertificateStatus(context.Background(), testCertHash); err == nil {
		t.Fatalf("expected error, got %+v", got)
	}
}

func TestCertificateStatusUnknownRevertIsNotAbsent(t *testing.T) {
	cases := map[string]func(*mockBesuNode){
		"other custom error": func(n *mockBesuNode) { n.callRevert = hexutil.Encode(selector("ZeroHash()")) },
		"empty revert data":  func(n *mockBesuNode) { n.callRevert = "0x" },
		"no code at address": func(n *mockBesuNode) { n.callResult = "0x" },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			client, primary, fallback := newStatusFixture(t)
			setup(primary)
			if got := mustStatus(t, client); got.Status != schema.AnchorPending {
				t.Fatalf("one node: got %s, want PENDING", got.Status)
			}
			fallback.mu.Lock()
			setup(fallback)
			fallback.mu.Unlock()
			if got, err := client.CertificateStatus(context.Background(), testCertHash); err == nil {
				t.Fatalf("both nodes: expected error, got %+v", got)
			}
		})
	}
}

func TestCertificateStatusReadsNonceBeforeRecord(t *testing.T) {
	cases := map[string]struct {
		method string
		after  int
	}{
		"mined after the nonce read":  {"eth_getTransactionCount", 2},
		"mined after the record read": {"eth_call", 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			primary, primarySrv := newMockBesuNode()
			t.Cleanup(primarySrv.Close)
			client, _, _ := newTestBesuClient(t, primarySrv.URL, "")
			primary.pendingAhead = 1
			seen := 0
			primary.afterRPC = func(method string) {
				if method != tc.method {
					return
				}
				if seen++; seen == tc.after {
					primary.nonce++
					primary.pendingAhead = 0
					primary.register(10)
				}
			}
			if got := mustStatus(t, client); got.Status == schema.AnchorAbsent || got.Status == "" {
				t.Fatalf("got %q for a mined transaction", got.Status)
			}
		})
	}
}

func TestCertificateStatusScansLogsInChunks(t *testing.T) {
	// Blocks on both sides of each chunk boundary, counted back from head 20000.
	for _, block := range []uint64{0, 10, 5000, 5001, 15_000, 15_001, 20_000} {
		client, primary, fallback := newStatusFixture(t)
		for _, node := range []*mockBesuNode{primary, fallback} {
			node.register(block)
			node.head = 20_000
		}
		if got := mustStatus(t, client); got != registeredStatus() {
			t.Fatalf("block %d: got %+v, want %+v", block, got, registeredStatus())
		}
		primary.mu.Lock()
		if primary.maxLogSpan > 5000 {
			t.Fatalf("block %d: request spans %d blocks", block, primary.maxLogSpan)
		}
		primary.mu.Unlock()
	}
}

func TestMonitorStatusHandler(t *testing.T) {
	get := func(useMTLS bool, fake *fakeChainSubmitter, certHash string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/v1/monitor/certificates/"+certHash, nil)
		newMonitorMux(useMTLS, &monitorServer{chain: fake}).ServeHTTP(w, r)
		return w
	}

	t.Run("200", func(t *testing.T) {
		fake := &fakeChainSubmitter{status: registeredStatus()}
		w := get(false, fake, testCertHash)
		var got schema.MonitorCertificateStatus
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got != registeredStatus() {
			t.Fatalf("got status=%d body=%s", w.Code, w.Body)
		}
	})

	t.Run("400", func(t *testing.T) {
		fake := &fakeChainSubmitter{}
		if w := get(false, fake, "nothex"); w.Code != http.StatusBadRequest || fake.statusCall != 0 {
			t.Fatalf("got status=%d calls=%d, want 400 and 0", w.Code, fake.statusCall)
		}
	})

	t.Run("502", func(t *testing.T) {
		fake := &fakeChainSubmitter{statusErr: errors.New("besu-internal-detail")}
		w := get(false, fake, testCertHash)
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "UPSTREAM_ERROR") ||
			strings.Contains(w.Body.String(), "besu-internal-detail") {
			t.Fatalf("got status=%d body=%s", w.Code, w.Body)
		}
	})

	t.Run("403 without the oracle certificate", func(t *testing.T) {
		fake := &fakeChainSubmitter{}
		if w := get(true, fake, testCertHash); w.Code != http.StatusForbidden || fake.statusCall != 0 {
			t.Fatalf("got status=%d calls=%d, want 403 and 0", w.Code, fake.statusCall)
		}
	})
}

// gateOn blocks the first request for method until release is called.
func gateOn(t *testing.T, node *mockBesuNode, method string) (entered <-chan struct{}, release func()) {
	t.Helper()
	in, out := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	node.gate = func(got string) {
		if got == method && first.CompareAndSwap(false, true) {
			close(in)
			<-out
		}
	}
	release = sync.OnceFunc(func() { close(out) })
	t.Cleanup(release)
	return in, release
}

type submission struct {
	txHash string
	err    error
}

func register(ctx context.Context, client *besuChainClient, req schema.MonitorEnforceRequest) <-chan submission {
	done := make(chan submission, 1)
	go func() {
		txHash, err := client.RegisterCertificate(ctx, req)
		done <- submission{txHash, err}
	}()
	return done
}

// newGatedFixture starts one node; the gate releases before the server closes.
func newGatedFixture(t *testing.T, method string) (*besuChainClient, *mockBesuNode, <-chan struct{}, func()) {
	t.Helper()
	node, srv := newMockBesuNode()
	t.Cleanup(srv.Close)
	client, _, _ := newTestBesuClient(t, srv.URL, "")
	entered, release := gateOn(t, node, method)
	return client, node, entered, release
}

func sentTxs(node *mockBesuNode) int {
	node.mu.Lock()
	defer node.mu.Unlock()
	return len(node.rawTxs)
}

func TestSubmissionOutlivesCancelledCaller(t *testing.T) {
	for _, method := range []string{"eth_sendRawTransaction", "eth_getTransactionReceipt"} {
		t.Run("cancelled during "+method, func(t *testing.T) {
			client, node, entered, release := newGatedFixture(t, method)
			req, _, _ := setupMonitorFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			done := register(ctx, client, req)
			<-entered
			cancel()
			if got := mustStatus(t, client); got.Status != schema.AnchorPending {
				t.Errorf("status while submitting: got %s, want PENDING", got.Status)
			}
			release()

			result := <-done
			if result.err != nil || result.txHash == "" {
				t.Fatalf("submission was not completed: %+v", result)
			}
			if sent := sentTxs(node); sent != 1 {
				t.Fatalf("got %d transactions, want 1", sent)
			}
			if !client.oracle.mu.TryLock() {
				t.Fatal("signer lock not released")
			}
			client.oracle.mu.Unlock()
			if left := client.oracle.submissions.Load(); left != 0 {
				t.Fatalf("%d submissions still counted", left)
			}
		})
	}
}

func TestRevocationOutlivesCancelledCaller(t *testing.T) {
	client, node, entered, release := newGatedFixture(t, "eth_sendRawTransaction")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := client.RevokeCertificate(ctx, testCertHash, "CVE critica rilevata")
		done <- err
	}()
	<-entered
	cancel()
	release()

	if err := <-done; err != nil || sentTxs(node) != 1 {
		t.Fatalf("revocation was not completed: err=%v sent=%d", err, sentTxs(node))
	}
}

func TestQueuedSubmissionOfCancelledCallerIsNotSent(t *testing.T) {
	client, node, entered, release := newGatedFixture(t, "eth_sendRawTransaction")
	req, _, _ := setupMonitorFixture(t)

	running := register(context.Background(), client, req)
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	queued := register(ctx, client, req)
	cancel()
	release()

	if result := <-running; result.err != nil {
		t.Fatalf("running submission: %v", result.err)
	}
	if result := <-queued; !errors.Is(result.err, context.Canceled) {
		t.Fatalf("queued submission: got %+v, want context.Canceled", result)
	}
	if sent := sentTxs(node); sent != 1 {
		t.Fatalf("got %d transactions, want 1", sent)
	}
}

func TestCertificateStatusSubmissionQueuedDuringCheck(t *testing.T) {
	client, _, entered, release := newGatedFixture(t, "eth_call")
	req, _, _ := setupMonitorFixture(t)

	checked := make(chan schema.MonitorCertificateStatus, 1)
	go func() {
		got, err := client.CertificateStatus(context.Background(), testCertHash)
		if err != nil {
			t.Errorf("CertificateStatus: %v", err)
		}
		checked <- got
	}()
	<-entered

	queued := register(context.Background(), client, req)
	// The check holds the signer lock: the counter is the only sign that the submission arrived.
	for limit := time.Now().Add(time.Second); client.oracle.submissions.Load() == 0 && time.Now().Before(limit); {
		runtime.Gosched()
	}
	release()

	if got := <-checked; got.Status != schema.AnchorPending {
		t.Errorf("got %s with a queued submission, want PENDING", got.Status)
	}
	if result := <-queued; result.err != nil {
		t.Fatalf("queued submission: %v", result.err)
	}
}

// failedSubmission registers against two nodes that setup has broken and returns a settable clock.
func failedSubmission(t *testing.T, setup func(primary, fallback *mockBesuNode)) (*besuChainClient, *time.Time) {
	t.Helper()
	client, primary, fallback := newStatusFixture(t)
	setup(primary, fallback)
	client.txSubmitTimeout = 200 * time.Millisecond
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	client.now = func() time.Time { return clock }
	req, _, _ := setupMonitorFixture(t)
	if _, err := client.RegisterCertificate(context.Background(), req); err == nil {
		t.Fatal("expected the submission to fail")
	}
	return client, &clock
}

func TestCertificateStatusAfterUncertainSubmission(t *testing.T) {
	cases := map[string]func(primary, fallback *mockBesuNode){
		"broadcast lost on both nodes": func(primary, fallback *mockBesuNode) {
			primary.failSendTransport, fallback.failSendTransport = true, true
		},
		"fallback rejects after the primary is lost": func(primary, fallback *mockBesuNode) {
			primary.failSendTransport, fallback.sendError = true, "nonce too low"
		},
		"receipt never seen": func(primary, fallback *mockBesuNode) {
			primary.neverMine, fallback.neverMine = true, true
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			client, clock := failedSubmission(t, setup)
			start := *clock

			*clock = start.Add(89 * time.Second)
			if got := mustStatus(t, client); got.Status != schema.AnchorPending {
				t.Fatalf("after 89s: got %s, want PENDING", got.Status)
			}
			*clock = start.Add(90 * time.Second)
			if got := mustStatus(t, client); got.Status != schema.AnchorAbsent {
				t.Fatalf("after 90s: got %s, want ABSENT", got.Status)
			}
		})
	}
}

func TestCertificateStatusAfterDefiniteFailure(t *testing.T) {
	cases := map[string]func(primary, fallback *mockBesuNode){
		"gas estimation refused": func(primary, _ *mockBesuNode) { primary.revertOnEstimate = true },
		"reverted receipt":       func(primary, _ *mockBesuNode) { primary.revertReceipt = true },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			client, _ := failedSubmission(t, setup)
			if got := mustStatus(t, client); got.Status != schema.AnchorAbsent {
				t.Fatalf("got %s, want ABSENT", got.Status)
			}
		})
	}
}

func TestCertificateStatusRegisteredAfterUncertainSubmission(t *testing.T) {
	client, primary, _ := newStatusFixture(t)
	client.oracle.uncertainAt = time.Now()
	primary.register(10)

	if got := mustStatus(t, client); got != registeredStatus() {
		t.Fatalf("got %+v, want %+v", got, registeredStatus())
	}
}

func TestCertificateStatusNonceReadFailureIsNotAbsent(t *testing.T) {
	client, primary, _ := newStatusFixture(t)
	primary.failNonce = true

	if got := mustStatus(t, client); got.Status != schema.AnchorPending {
		t.Fatalf("got %s, want PENDING", got.Status)
	}
}

// A monitor that restarts cannot know what it sent before.
func TestCertificateStatusAfterRestartIsNotAbsent(t *testing.T) {
	_, srv := newMockBesuNode()
	t.Cleanup(srv.Close)
	oracleKey, _ := generateTestAccount(t)
	revokerKey, _ := generateTestAccount(t)
	client, err := newBesuChainClient(context.Background(), besuConfig{
		PrimaryURL:    srv.URL,
		RegistryAddr:  "0x1111111111111111111111111111111111111111",
		OraclePrivKey: oracleKey,
		RevokerKey:    revokerKey,
	})
	if err != nil {
		t.Fatalf("newBesuChainClient: %v", err)
	}
	t.Cleanup(client.Close)

	if got := mustStatus(t, client); got.Status != schema.AnchorPending {
		t.Fatalf("just started: got %s, want PENDING", got.Status)
	}
	client.now = func() time.Time { return time.Now().Add(uncertainWindow) }
	if got := mustStatus(t, client); got.Status != schema.AnchorAbsent {
		t.Fatalf("after the window: got %s, want ABSENT", got.Status)
	}
}
