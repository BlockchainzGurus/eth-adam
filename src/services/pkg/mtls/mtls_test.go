package mtls

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

func TestRequireMTLSOrDevOverride(t *testing.T) {
	tests := []struct {
		name     string
		certDir  string
		override string
		wantMTLS bool
		wantErr  bool
	}{
		{name: "cert dir set", certDir: "/etc/eth-adam/certs", wantMTLS: true},
		{name: "cert dir wins over the override", certDir: "/etc/eth-adam/certs", override: "true", wantMTLS: true},
		{name: "nothing set fails closed", wantErr: true},
		{name: "exact true unlocks plaintext HTTP", override: "true", wantMTLS: false},
		{name: "TRUE is not true", override: "TRUE", wantErr: true},
		{name: "True is not true", override: "True", wantErr: true},
		{name: "1 is not true", override: "1", wantErr: true},
		{name: "yes is not true", override: "yes", wantErr: true},
		{name: "padded true is not true", override: " true", wantErr: true},
		{name: "false", override: "false", wantErr: true},
		{name: "empty", override: "", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TLS_CERT_DIR", tc.certDir)
			t.Setenv("ALLOW_INSECURE_DEV_HTTP", tc.override)
			got, err := RequireMTLSOrDevOverride()
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.wantMTLS {
				t.Fatalf("useMTLS = %v, want %v", got, tc.wantMTLS)
			}
		})
	}
}

// --- TLS 1.2 bundle listener ---

const bundlePattern = "GET /v1/oracle/jobs/{jobId}/verification-bundle"

type testPKI struct {
	dir    string // server cert dir: ca.crt, oracle.crt, oracle.key
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	pool   *x509.CertPool
}

func writePEM(t *testing.T, path, blockType string, der []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func newCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ca key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("ca cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse ca: %v", err)
	}
	return cert, key
}

func issue(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, key crypto.Signer, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatalf("issue %s: %v", cn, err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// newTestPKI writes ca.crt and an RSA oracle server keypair (like deploy/scripts/setup.sh) into a temp dir.
func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	ca, caKey := newCA(t, "eth-adam-test-ca")
	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	server := issue(t, ca, caKey, "oracle", serverKey, x509.ExtKeyUsageServerAuth)

	dir := t.TempDir()
	writePEM(t, filepath.Join(dir, "ca.crt"), "CERTIFICATE", ca.Raw, 0o600)
	writePEM(t, filepath.Join(dir, "oracle.crt"), "CERTIFICATE", server.Certificate[0], 0o600)
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	writePEM(t, filepath.Join(dir, "oracle.key"), "PRIVATE KEY", keyDER, 0o600)

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &testPKI{dir: dir, caCert: ca, caKey: caKey, pool: pool}
}

func (p *testPKI) clientCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("client key: %v", err)
	}
	return issue(t, p.caCert, p.caKey, cn, key, x509.ExtKeyUsageClientAuth)
}

// bundleHandler stands in for the oracle handler: it answers 501 like main does.
var bundleHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotImplemented)
	_, _ = w.Write([]byte(`{"code":"NOT_IMPLEMENTED"}`))
})

// startBundleServer serves NewBundleServer on a loopback port and returns its address.
func startBundleServer(t *testing.T, pki *testPKI, handler http.Handler) string {
	t.Helper()
	srv, err := NewBundleServer("127.0.0.1:0", pki.dir, "oracle", []string{"zk-prover"}, bundlePattern, handler)
	if err != nil {
		t.Fatalf("NewBundleServer: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// bundleClient returns an HTTP client with the given TLS settings that trusts the test CA.
func bundleClient(pki *testPKI, cfg *tls.Config) *http.Client {
	cfg.RootCAs = pki.pool
	cfg.ServerName = "oracle"
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true},
	}
}

// result is a fully read HTTP response.
type result struct {
	status            int
	proto             int
	header            http.Header
	transferEncodings []string
	tls               *tls.ConnectionState
	body              string
}

func get(t *testing.T, client *http.Client, addr, path string) result {
	t.Helper()
	resp, err := client.Get("https://" + addr + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	return readResult(t, resp)
}

func readResult(t *testing.T, resp *http.Response) result {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return result{
		status: resp.StatusCode, proto: resp.ProtoMajor, header: resp.Header,
		transferEncodings: resp.TransferEncoding, tls: resp.TLS, body: string(body),
	}
}

func assertContentLength(t *testing.T, r result) {
	t.Helper()
	if got := r.header.Get("Content-Length"); got != strconv.Itoa(len(r.body)) {
		t.Fatalf("Content-Length %q, want %d", got, len(r.body))
	}
	if len(r.transferEncodings) != 0 {
		t.Fatalf("Transfer-Encoding %v, want none", r.transferEncodings)
	}
}

func TestLoadTLS12BundleServerConfig(t *testing.T) {
	pki := newTestPKI(t)
	cfg, err := LoadTLS12BundleServerConfig(pki.dir, "oracle")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.MinVersion != tls.VersionTLS12 || cfg.MaxVersion != tls.VersionTLS12 {
		t.Fatalf("versions %x-%x, want exactly TLS 1.2", cfg.MinVersion, cfg.MaxVersion)
	}
	if cfg.ClientAuth != tls.RequireAndVerifyClientCert || cfg.ClientCAs == nil {
		t.Fatal("client certificate verification must be mandatory")
	}
	want := []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
	if len(cfg.CipherSuites) != len(want) || cfg.CipherSuites[0] != want[0] || cfg.CipherSuites[1] != want[1] {
		t.Fatalf("cipher suites %v, want %v", cfg.CipherSuites, want)
	}

	if _, err := LoadTLS12BundleServerConfig(pki.dir, "missing"); err == nil {
		t.Fatal("expected an error for a missing keypair")
	}
	if _, err := LoadTLS12BundleServerConfig(t.TempDir(), "oracle"); err == nil {
		t.Fatal("expected an error for a missing ca.crt")
	}
}

func TestNewBundleServerRequiresAllowedCNs(t *testing.T) {
	pki := newTestPKI(t)
	if _, err := NewBundleServer(":0", pki.dir, "oracle", nil, bundlePattern, bundleHandler); err == nil {
		t.Fatal("a bundle listener without allowed CNs must be refused")
	}
}

func TestBundleServerAcceptsZKProverOverTLS12(t *testing.T) {
	pki := newTestPKI(t)
	addr := startBundleServer(t, pki, bundleHandler)
	client := bundleClient(pki, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.clientCert(t, "zk-prover")},
	})

	r := get(t, client, addr, "/v1/oracle/jobs/job_abc/verification-bundle")
	if r.status != http.StatusNotImplemented {
		t.Fatalf("status %d, want the handler's 501", r.status)
	}
	assertContentLength(t, r)
	if r.tls == nil || r.tls.Version != tls.VersionTLS12 || r.tls.CipherSuite != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 {
		t.Fatalf("negotiated %+v, want TLS 1.2 ECDHE-RSA-AES128-GCM", r.tls)
	}
}

func TestBundleServerRejectsTLS13Only(t *testing.T) {
	pki := newTestPKI(t)
	addr := startBundleServer(t, pki, bundleHandler)
	client := bundleClient(pki, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pki.clientCert(t, "zk-prover")},
	})
	if resp, err := client.Get("https://" + addr + "/v1/oracle/jobs/job_abc/verification-bundle"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a TLS 1.3-only client must not complete the handshake")
	}
}

func TestBundleServerRejectsUnlistedCipherSuite(t *testing.T) {
	pki := newTestPKI(t)
	addr := startBundleServer(t, pki, bundleHandler)
	client := bundleClient(pki, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256},
		Certificates: []tls.Certificate{pki.clientCert(t, "zk-prover")},
	})
	if resp, err := client.Get("https://" + addr + "/v1/oracle/jobs/job_abc/verification-bundle"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a client limited to other cipher suites must not complete the handshake")
	}
}

func TestBundleServerRejectsMissingOrUntrustedClientCertificate(t *testing.T) {
	pki := newTestPKI(t)
	addr := startBundleServer(t, pki, bundleHandler)

	otherCA, otherKey := newCA(t, "rogue-ca")
	rogueKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("rogue key: %v", err)
	}
	rogue := issue(t, otherCA, otherKey, "zk-prover", rogueKey, x509.ExtKeyUsageClientAuth)

	for name, certs := range map[string][]tls.Certificate{
		"no client certificate":             {},
		"CN zk-prover signed by another CA": {rogue},
	} {
		t.Run(name, func(t *testing.T) {
			client := bundleClient(pki, &tls.Config{
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				Certificates: certs,
			})
			if resp, err := client.Get("https://" + addr + "/v1/oracle/jobs/job_abc/verification-bundle"); err == nil {
				_ = resp.Body.Close()
				t.Fatalf("request succeeded with status %d", resp.StatusCode)
			}
		})
	}
}

func TestBundleServerRejectsOtherCommonNames(t *testing.T) {
	pki := newTestPKI(t)
	addr := startBundleServer(t, pki, bundleHandler)

	for _, cn := range []string{"oracle", "verifier", "gateway", "zk-notary", "zk-prover-2", "ZK-PROVER"} {
		t.Run(cn, func(t *testing.T) {
			client := bundleClient(pki, &tls.Config{
				MinVersion:   tls.VersionTLS12,
				MaxVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{pki.clientCert(t, cn)},
			})
			// A valid certificate with the wrong CN is refused on every path, existing or not.
			for _, path := range []string{"/v1/oracle/jobs/job_abc/verification-bundle", "/healthz", "/anything"} {
				r := get(t, client, addr, path)
				if r.status != http.StatusForbidden {
					t.Fatalf("%s: status %d, want 403", path, r.status)
				}
				assertContentLength(t, r)
			}
		})
	}
}

func TestBundleServerExposesOnlyTheBundleRoute(t *testing.T) {
	pki := newTestPKI(t)
	addr := startBundleServer(t, pki, bundleHandler)
	client := bundleClient(pki, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.clientCert(t, "zk-prover")},
	})

	for path, want := range map[string]int{
		"/healthz":                             http.StatusNotFound,
		"/v1/oracle/analyzers/sync":            http.StatusNotFound,
		"/v1/certificates":                     http.StatusNotFound,
		"/v1/oracle/jobs/a/b/bundle":           http.StatusNotFound,
		"/v1/oracle/jobs//verification-bundle": http.StatusNotFound,
	} {
		r := get(t, client, addr, path)
		if r.status != want {
			t.Fatalf("%s: status %d, want %d", path, r.status, want)
		}
		assertContentLength(t, r)
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		req, err := http.NewRequest(method, "https://"+addr+"/v1/oracle/jobs/job_abc/verification-bundle", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		r := readResult(t, resp)
		_ = resp.Body.Close()
		if r.status != http.StatusMethodNotAllowed {
			t.Fatalf("%s: status %d, want 405", method, r.status)
		}
		assertContentLength(t, r)
	}
}

func TestBundleServerNeverUsesHTTP2OrChunking(t *testing.T) {
	pki := newTestPKI(t)
	// A handler that flushes and streams would normally be chunked: the buffering layer must prevent it.
	streaming := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Transfer-Encoding", "chunked")
		for i := 0; i < 5; i++ {
			_, _ = w.Write([]byte(strings.Repeat("a", 1000)))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	})
	addr := startBundleServer(t, pki, streaming)
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.clientCert(t, "zk-prover")},
		NextProtos:   []string{"h2", "http/1.1"},
		RootCAs:      pki.pool,
		ServerName:   "oracle",
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, DisableKeepAlives: true}}

	r := get(t, client, addr, "/v1/oracle/jobs/job_abc/verification-bundle")
	if r.proto != 1 {
		t.Fatalf("negotiated HTTP/%d, want HTTP/1.1", r.proto)
	}
	if len(r.body) != 5000 || r.status != http.StatusOK {
		t.Fatalf("got %d bytes with status %d", len(r.body), r.status)
	}
	assertContentLength(t, r)
}

func TestBundleServerRejectsOversizedResponses(t *testing.T) {
	pki := newTestPKI(t)
	oversized := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", maxBundleBodyBytes+1)))
	})
	addr := startBundleServer(t, pki, oversized)
	client := bundleClient(pki, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.clientCert(t, "zk-prover")},
	})
	r := get(t, client, addr, "/v1/oracle/jobs/job_abc/verification-bundle")
	if r.status != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", r.status)
	}
	if strings.Contains(r.body, "aaaa") {
		t.Fatal("partial oversized body must not be sent")
	}
	assertContentLength(t, r)
}

func TestMainListenerStaysTLS13(t *testing.T) {
	pki := newTestPKI(t)
	t.Setenv("TLS_CERT_DIR", pki.dir)
	l, err := mainListener("oracle", "127.0.0.1:0", true, nil)
	if err != nil {
		t.Fatalf("mainListener: %v", err)
	}
	if l.srv.TLSConfig.MinVersion != tls.VersionTLS13 || l.srv.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatal("the main listener must remain TLS 1.3 with mandatory client certificates")
	}
	if _, err := mainListener("oracle", ":0", true, nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	t.Setenv("TLS_CERT_DIR", "")
	if _, err := mainListener("oracle", ":0", true, nil); err == nil {
		t.Fatal("mTLS without TLS_CERT_DIR must fail")
	}
}

// --- Listener lifecycle ---

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s is not listening", addr)
}

func plainListener(label, addr string) listener {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("pong")) })
	return listener{label: label, srv: newServer(addr, mux)}
}

func isRefused(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return false
	}
	return true
}

func TestRunListenersShutsDownBothOnCancel(t *testing.T) {
	addrA, addrB := freeAddr(t), freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runListeners(ctx, "test", []listener{plainListener("main", addrA), plainListener("bundle", addrB)})
	}()
	waitListening(t, addrA)
	waitListening(t, addrB)

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("graceful shutdown returned %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("runListeners did not return after cancellation")
	}
	if !isRefused(addrA) || !isRefused(addrB) {
		t.Fatal("both listeners must be closed after shutdown")
	}
}

func TestRunListenersExitsWhenOneListenerFails(t *testing.T) {
	good := freeAddr(t)
	// Occupy a port so that the second listener cannot bind it.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = busy.Close() }()

	done := make(chan error, 1)
	go func() {
		done <- runListeners(context.Background(), "test", []listener{
			plainListener("main", good),
			plainListener("bundle", busy.Addr().String()),
		})
	}()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "bundle listener") {
			t.Fatalf("got %v, want an error naming the failed listener", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the process-level error did not surface when a listener failed")
	}
	if !isRefused(good) {
		t.Fatal("the healthy listener must be shut down when its sibling fails")
	}
}

func TestServeServiceWithBundleRefusesPlaintextBundle(t *testing.T) {
	t.Setenv("TLS_CERT_DIR", "")
	plain := &http.Server{Addr: "127.0.0.1:0", Handler: http.NotFoundHandler()}
	if err := ServeServiceWithBundle("oracle", "127.0.0.1:0", false, nil, plain); err == nil {
		t.Fatal("a bundle server without TLSConfig must be refused before anything starts")
	}

	noClientAuth := &http.Server{Addr: "127.0.0.1:0", Handler: http.NotFoundHandler(), TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if err := ServeServiceWithBundle("oracle", "127.0.0.1:0", false, nil, noClientAuth); err == nil {
		t.Fatal("a bundle server that does not require client certificates must be refused")
	}
}
