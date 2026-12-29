//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
)

type scenarioOutput struct {
	CertHash     string `json:"certHash"`
	SBOMHash     string `json:"sbomHash"`
	CommitHash   string `json:"commitHash"`
	SourceDigest string `json:"sourceDigest"`
	Proof        string `json:"proof"`
	PublicInputs string `json:"publicInputs"`
}

func TestBundleMatchesContract(t *testing.T) {
	kinds := []schema.AnalyzerKind{
		schema.AnalyzerSAST,
		schema.AnalyzerDAST,
		schema.AnalyzerLLM,
		schema.AnalyzerSBOM,
	}
	privKeys := make(map[schema.AnalyzerKind]ed25519.PrivateKey, len(kinds))
	pubKeys := make(map[schema.AnalyzerKind]ed25519.PublicKey, len(kinds))
	for _, kind := range kinds {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate %s ed25519 key: %v", kind, err)
		}
		privKeys[kind] = priv
		pubKeys[kind] = pub
	}

	bundle, err := newBundle("job_e2e-contract-test", time.Now().UTC(), privKeys)
	if err != nil {
		t.Fatalf("newBundle: %v", err)
	}
	if len(bundle.Attestations) != len(kinds) {
		t.Fatalf("got %d attestations, want %d", len(bundle.Attestations), len(kinds))
	}
	for _, att := range bundle.Attestations {
		pub, ok := pubKeys[att.Kind]
		if !ok {
			t.Fatalf("unexpected attestation kind %q", att.Kind)
		}
		if !crypto.VerifyAttestation(att, pub) {
			t.Fatalf("attestation %s failed signature verification", att.Kind)
		}
	}

	gotRaw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(gotRaw, &got); err != nil {
		t.Fatalf("unmarshal generated bundle: %v", err)
	}

	fixtureRaw, err := os.ReadFile("../../testdata/zktls/bundle.json")
	if err != nil {
		t.Fatalf("read fixture bundle.json: %v", err)
	}
	var want map[string]any
	if err := json.Unmarshal(fixtureRaw, &want); err != nil {
		t.Fatalf("unmarshal fixture bundle.json: %v", err)
	}

	gotTopKeys := mapKeys(got)
	wantTopKeys := mapKeys(want)
	if !reflect.DeepEqual(gotTopKeys, wantTopKeys) || len(gotTopKeys) != 11 {
		t.Fatalf("top-level keys mismatch: got=%v want=%v", gotTopKeys, wantTopKeys)
	}

	wantAtts, ok := want["attestations"].([]any)
	if !ok || len(wantAtts) == 0 {
		t.Fatalf("fixture missing attestations array")
	}
	wantAttMap, ok := wantAtts[0].(map[string]any)
	if !ok {
		t.Fatalf("fixture attestation is not a JSON object")
	}
	wantAttKeys := mapKeys(wantAttMap)

	gotAtts, ok := got["attestations"].([]any)
	if !ok || len(gotAtts) != len(kinds) {
		t.Fatalf("generated bundle attestations invalid: %T (len=%d)", got["attestations"], len(gotAtts))
	}
	for i, rawAtt := range gotAtts {
		attMap, ok := rawAtt.(map[string]any)
		if !ok {
			t.Fatalf("attestation[%d] is not a JSON object", i)
		}
		gotAttKeys := mapKeys(attMap)
		if !reflect.DeepEqual(gotAttKeys, wantAttKeys) || len(gotAttKeys) != 10 {
			t.Fatalf("attestation[%d] keys mismatch: got=%v want=%v", i, gotAttKeys, wantAttKeys)
		}
		issuedAt, ok := attMap["issuedAt"].(string)
		if !ok || !strings.HasSuffix(issuedAt, "Z") {
			t.Fatalf("attestation[%d] issuedAt=%v must end with Z", i, attMap["issuedAt"])
		}
		if len(issuedAt) != 20 && (len(issuedAt) < 22 || len(issuedAt) > 30) {
			t.Fatalf("attestation[%d] issuedAt=%q has invalid length %d", i, issuedAt, len(issuedAt))
		}
	}
}

func TestScenario(t *testing.T) {
	e2eCase := os.Getenv("E2E_CASE")
	if e2eCase == "" {
		t.Skip("E2E_CASE not set")
	}

	var issuedAt time.Time
	switch e2eCase {
	case "valid", "second", "tampered":
		issuedAt = time.Now().UTC().Add(-1 * time.Minute)
	case "stale":
		issuedAt = time.Now().UTC().Add(-25 * time.Hour)
	default:
		t.Fatalf("unknown E2E_CASE %q (want valid, second, stale, or tampered)", e2eCase)
	}

	certDir := requireEnv(t, "TLS_CERT_DIR")
	keysDir := requireEnv(t, "E2E_KEYS_DIR")
	outDir := requireEnv(t, "E2E_OUT_DIR")
	proverURL := requireEnv(t, "E2E_PROVER_URL")

	keys, err := loadEd25519PrivateKeys(keysDir)
	if err != nil {
		t.Fatalf("load ed25519 keys: %v", err)
	}

	bundle, err := newBundle("job_e2e-"+e2eCase, issuedAt, keys)
	if err != nil {
		t.Fatalf("newBundle: %v", err)
	}
	if e2eCase == "tampered" {
		bundle.Attestations[0].Signature[0] ^= 0xff
	}

	bundleJSON, err := json.Marshal(bundle)
	if err != nil {
		t.Fatalf("marshal bundle: %v", err)
	}

	startBundleServer(t, certDir, bundle.JobID, bundleJSON)

	status, body := callProver(t, certDir, proverURL, bundle)
	outPath := filepath.Join(filepath.Clean(outDir), e2eCase+".json")

	if e2eCase == "tampered" {
		if status != http.StatusBadGateway {
			t.Fatalf("tampered case: got HTTP %d, want %d (body=%s)", status, http.StatusBadGateway, body)
		}
		if _, err := os.Stat(outPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("tampered case must not write %s (stat err=%v)", outPath, err)
		}
		return
	}

	if status != http.StatusOK {
		t.Fatalf("case %s: got HTTP %d, want %d (body=%s)", e2eCase, status, http.StatusOK, body)
	}

	var proofResp schema.ProofResponse
	if err := json.Unmarshal(body, &proofResp); err != nil {
		t.Fatalf("decode ProofResponse: %v", err)
	}
	if proofResp.Mode != "noir" {
		t.Fatalf("got mode %q, want noir", proofResp.Mode)
	}
	if !proofResp.ValidLocally {
		t.Fatalf("got valid_locally=false, want true")
	}
	if !strings.HasPrefix(proofResp.ProofHex, "0x") || len(proofResp.ProofHex) <= 2 {
		t.Fatalf("invalid proof_hex %q", proofResp.ProofHex)
	}
	if !strings.HasPrefix(proofResp.PublicInputsHex, "0x") || len(proofResp.PublicInputsHex) <= 2 {
		t.Fatalf("invalid public_inputs_hex %q", proofResp.PublicInputsHex)
	}

	commitHash, err := crypto.CommitSHAToBytes32Hex(bundle.CommitSHA)
	if err != nil {
		t.Fatalf("CommitSHAToBytes32Hex: %v", err)
	}

	output := scenarioOutput{
		CertHash:     "0x" + bundle.CertHashSHA256,
		SBOMHash:     "0x" + bundle.SBOMHashSHA256,
		CommitHash:   commitHash,
		SourceDigest: "0x" + bundle.SourceDigestSHA256,
		Proof:        proofResp.ProofHex,
		PublicInputs: proofResp.PublicInputsHex,
	}
	rawOut, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		t.Fatalf("marshal scenario output: %v", err)
	}
	if err := os.WriteFile(outPath, rawOut, 0o600); err != nil {
		t.Fatalf("write %s: %v", outPath, err)
	}
}

func startBundleServer(t *testing.T, certDir, expectedJobID string, bundleJSON []byte) {
	t.Helper()

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("jobId") != expectedJobID {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write(bundleJSON); err != nil {
			t.Logf("write bundle response: %v", err)
		}
	})

	srv, err := mtls.NewBundleServer(bundleListenAddr, certDir, "oracle", []string{"zk-prover"}, bundleRoutePattern, handler)
	if err != nil {
		t.Fatalf("NewBundleServer: %v", err)
	}

	ln, err := net.Listen("tcp", bundleListenAddr)
	if err != nil {
		t.Fatalf("listen %s: %v", bundleListenAddr, err)
	}

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.ServeTLS(ln, "", "")
	}()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Logf("shutdown bundle server: %v", err)
		}
		if err := <-serveErrCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Logf("bundle server stopped with error: %v", err)
		}
	})
}

func callProver(t *testing.T, certDir, proverURL string, bundle verificationBundle) (int, []byte) {
	t.Helper()

	clientTLS, err := mtls.LoadClientTLSConfig(certDir, "oracle")
	if err != nil {
		t.Fatalf("LoadClientTLSConfig: %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: clientTLS},
		Timeout:   120 * time.Second,
	}

	endpoint := strings.TrimRight(proverURL, "/")
	if !strings.HasSuffix(endpoint, "/prove") {
		endpoint += "/prove"
	}

	reqBody, err := json.Marshal(schema.ProofRequest{
		JobID:        bundle.JobID,
		Owner:        bundle.Owner,
		Repo:         bundle.Repo,
		CommitSHA:    bundle.CommitSHA,
		SourceDigest: bundle.SourceDigestSHA256,
		CertHash:     bundle.CertHashSHA256,
		SBOMHash:     bundle.SBOMHashSHA256,
	})
	if err != nil {
		t.Fatalf("marshal ProofRequest: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("build POST /prove request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", endpoint, err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			t.Logf("close prover response body: %v", closeErr)
		}
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read prover response body: %v", err)
	}
	return resp.StatusCode, body
}

func requireEnv(t *testing.T, name string) string {
	t.Helper()
	val := os.Getenv(name)
	if val == "" {
		t.Fatalf("%s environment variable is required", name)
	}
	return val
}

func mapKeys(m map[string]any) map[string]struct{} {
	keys := make(map[string]struct{}, len(m))
	for k := range m {
		keys[k] = struct{}{}
	}
	return keys
}
