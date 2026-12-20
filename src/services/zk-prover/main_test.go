package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"eth-adam/services/pkg/schema"
)

func validProofRequest() schema.ProofRequest {
	return schema.ProofRequest{
		JobID:        "job-123_abc.1",
		Owner:        "eth-adam",
		Repo:         "sample-repo.sol",
		CommitSHA:    strings.Repeat("a", 40),
		SourceDigest: strings.Repeat("b", 64),
		CertHash:     strings.Repeat("c", 64),
		SBOMHash:     strings.Repeat("d", 64),
	}
}

func marshalReq(t *testing.T, req schema.ProofRequest) []byte {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return b
}

func decodeErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body %q: %v", rec.Body.String(), err)
	}
	return body.Code
}

func tlsStateWithCN(cn string) *tls.ConnectionState {
	return &tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{
			{
				{Subject: pkix.Name{CommonName: cn}},
			},
		},
	}
}

func TestMockProverDeterministicDigest(t *testing.T) {
	req := validProofRequest()
	raw := req.Owner + "/" + req.Repo + ":" + req.CommitSHA + ":" + req.SourceDigest + ":" + req.CertHash + ":" + req.SBOMHash
	sum := sha256.Sum256([]byte(raw))
	wantDigest := hex.EncodeToString(sum[:])
	wantPrefixed := "0x" + wantDigest

	resp1, err := (MockProver{}).Prove(context.Background(), req)
	if err != nil {
		t.Fatalf("MockProver.Prove returned error: %v", err)
	}
	resp2, err := (MockProver{}).Prove(context.Background(), req)
	if err != nil {
		t.Fatalf("second MockProver.Prove returned error: %v", err)
	}

	if resp1.Mode != "mock" || !resp1.ValidLocally {
		t.Fatalf("unexpected mode/valid_locally: %+v", resp1)
	}
	if resp1.ProofHex != wantPrefixed || resp1.PublicInputsHex != wantPrefixed || resp1.DataHashHex != wantPrefixed {
		t.Fatalf("hex fields mismatch: got proof=%s pub=%s hash=%s want=%s",
			resp1.ProofHex, resp1.PublicInputsHex, resp1.DataHashHex, wantPrefixed)
	}
	if resp2.ProofHex != resp1.ProofHex {
		t.Fatalf("expected deterministic output: %s vs %s", resp1.ProofHex, resp2.ProofHex)
	}
	if resp1.Attestation["mock"] != true ||
		resp1.Attestation["job_id"] != req.JobID ||
		resp1.Attestation["commit_sha"] != req.CommitSHA ||
		resp1.Attestation["source_digest"] != req.SourceDigest ||
		resp1.Attestation["binding_digest"] != wantDigest {
		t.Fatalf("unexpected attestation map: %#v", resp1.Attestation)
	}
}

func TestInternalTokenAuthMiddleware(t *testing.T) {
	body := marshalReq(t, validProofRequest())
	handler := buildProveHandler(false, func() (Prover, error) {
		return MockProver{}, nil
	})

	tests := []struct {
		name        string
		authKey     string
		requireAuth string
		headerToken string
		wantStatus  int
		wantCode    string
	}{
		{
			name:        "valid token allowed",
			authKey:     "secret-token-value",
			headerToken: "secret-token-value",
			wantStatus:  http.StatusOK,
		},
		{
			name:       "missing token rejected",
			authKey:    "secret-token-value",
			wantStatus: http.StatusForbidden,
			wantCode:   "FORBIDDEN",
		},
		{
			name:        "wrong token rejected",
			authKey:     "secret-token-value",
			headerToken: "wrong-token-value",
			wantStatus:  http.StatusForbidden,
			wantCode:    "FORBIDDEN",
		},
		{
			name:        "require auth true with unset key returns 503",
			authKey:     "",
			requireAuth: "true",
			wantStatus:  http.StatusServiceUnavailable,
			wantCode:    "SERVICE_UNAVAILABLE",
		},
		{
			name:        "require auth 1 with placeholder key returns 503",
			authKey:     authPlaceholder,
			requireAuth: "1",
			wantStatus:  http.StatusServiceUnavailable,
			wantCode:    "SERVICE_UNAVAILABLE",
		},
		{
			name:        "require auth yes with unset key returns 503",
			authKey:     "",
			requireAuth: "YES",
			wantStatus:  http.StatusServiceUnavailable,
			wantCode:    "SERVICE_UNAVAILABLE",
		},
		{
			name:        "require auth false with unset key allows",
			authKey:     "",
			requireAuth: "false",
			wantStatus:  http.StatusOK,
		},
		{
			name:        "require auth false with placeholder key allows",
			authKey:     authPlaceholder,
			requireAuth: "false",
			wantStatus:  http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ZK_PROVER_AUTH_KEY", tc.authKey)
			t.Setenv("REQUIRE_INTERNAL_AUTH", tc.requireAuth)

			r := httptest.NewRequest(http.MethodPost, "/prove", bytes.NewReader(body))
			if tc.headerToken != "" {
				r.Header.Set("X-Internal-Token", tc.headerToken)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantCode != "" && decodeErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("code=%s want=%s", decodeErrorCode(t, rec), tc.wantCode)
			}
		})
	}
}

func TestMTLSClientCNGuard(t *testing.T) {
	t.Setenv("ZK_PROVER_AUTH_KEY", "test-key")
	t.Setenv("REQUIRE_INTERNAL_AUTH", "true")

	body := marshalReq(t, validProofRequest())
	handler := buildProveHandler(true, func() (Prover, error) {
		return MockProver{}, nil
	})

	tests := []struct {
		name       string
		tlsState   *tls.ConnectionState
		wantStatus int
		wantCode   string
	}{
		{
			name:       "missing TLS state rejected",
			tlsState:   nil,
			wantStatus: http.StatusForbidden,
			wantCode:   "FORBIDDEN",
		},
		{
			name:       "wrong client CN rejected",
			tlsState:   tlsStateWithCN("gateway"),
			wantStatus: http.StatusForbidden,
			wantCode:   "FORBIDDEN",
		},
		{
			name:       "oracle client CN allowed",
			tlsState:   tlsStateWithCN("oracle"),
			wantStatus: http.StatusOK,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/prove", bytes.NewReader(body))
			r.Header.Set("X-Internal-Token", "test-key")
			r.TLS = tc.tlsState
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantCode != "" && decodeErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("code=%s want=%s", decodeErrorCode(t, rec), tc.wantCode)
			}
		})
	}
}

func TestProveInputValidation(t *testing.T) {
	t.Setenv("ZK_PROVER_AUTH_KEY", "")
	t.Setenv("REQUIRE_INTERNAL_AUTH", "false")

	handler := buildProveHandler(false, func() (Prover, error) {
		return MockProver{}, nil
	})

	makeReq := func(mod func(*schema.ProofRequest)) []byte {
		req := validProofRequest()
		mod(&req)
		return marshalReq(t, req)
	}

	tests := []struct {
		name       string
		payload    []byte
		nilBody    bool
		wantStatus int
		wantCode   string
	}{
		{
			name:       "nil body rejected",
			nilBody:    true,
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "unknown JSON field rejected",
			payload:    []byte(`{"job_id":"j1","owner":"o","repo":"r","commit_sha":"` + strings.Repeat("a", 40) + `","source_digest":"` + strings.Repeat("b", 64) + `","cert_hash":"` + strings.Repeat("c", 64) + `","sbom_hash":"` + strings.Repeat("d", 64) + `","extra":true}`),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "trailing JSON garbage rejected",
			payload:    append(marshalReq(t, validProofRequest()), []byte(` {"extra":1}`)...),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "oversized payload over 32 KiB rejected",
			payload:    []byte(`{"job_id":"` + strings.Repeat("a", 33<<10) + `"}`),
			wantStatus: http.StatusRequestEntityTooLarge,
			wantCode:   "PAYLOAD_TOO_LARGE",
		},
		{
			name:       "oversized trailing payload rejected",
			payload:    append(marshalReq(t, validProofRequest()), bytes.Repeat([]byte(" "), 33<<10)...),
			wantStatus: http.StatusRequestEntityTooLarge,
			wantCode:   "PAYLOAD_TOO_LARGE",
		},
		{
			name:       "invalid commit_sha rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.CommitSHA = strings.Repeat("A", 40) }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "invalid source_digest rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.SourceDigest = "short" }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "invalid cert_hash rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.CertHash = strings.Repeat("z", 64) }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "invalid sbom_hash rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.SBOMHash = strings.Repeat("0", 63) }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "job_id path traversal rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.JobID = "job..1" }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "job_id slash rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.JobID = "job/1" }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "job_id too long rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.JobID = strings.Repeat("j", 65) }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "owner traversal rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.Owner = "foo..bar" }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "owner backslash rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.Owner = `foo\bar` }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "owner control char rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.Owner = "foo\x00bar" }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "repo traversal rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.Repo = ".." }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "repo newline rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.Repo = "repo\n" }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
		{
			name:       "repo too long rejected",
			payload:    makeReq(func(r *schema.ProofRequest) { r.Repo = strings.Repeat("r", 101) }),
			wantStatus: http.StatusBadRequest,
			wantCode:   "BAD_REQUEST",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var r *http.Request
			if tc.nilBody {
				r = httptest.NewRequest(http.MethodPost, "/prove", nil)
				r.Body = nil
			} else {
				r = httptest.NewRequest(http.MethodPost, "/prove", bytes.NewReader(tc.payload))
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if decodeErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("code=%s want=%s", decodeErrorCode(t, rec), tc.wantCode)
			}
		})
	}
}

func TestProveStrategySelectionAndTLSNotary(t *testing.T) {
	t.Setenv("ZK_PROVER_AUTH_KEY", "")
	t.Setenv("REQUIRE_INTERNAL_AUTH", "false")

	body := marshalReq(t, validProofRequest())
	handler := buildProveHandler(false, newProverFromEnv)

	tests := []struct {
		name          string
		mode          string
		setNotaryURL  bool
		notaryURL     string
		notaryAddress string
		wantStatus    int
		wantCode      string
	}{
		{
			name:       "unset mode defaults to mock",
			mode:       "",
			wantStatus: http.StatusOK,
		},
		{
			name:       "explicit mock mode returns 200",
			mode:       "mock",
			wantStatus: http.StatusOK,
		},
		{
			name:          "tlsnotary missing address returns 503",
			mode:          "tlsnotary",
			notaryAddress: "",
			wantStatus:    http.StatusServiceUnavailable,
			wantCode:      "SERVICE_UNAVAILABLE",
		},
		{
			name:          "tlsnotary zero address returns 503",
			mode:          "tlsnotary",
			notaryAddress: "0x0000000000000000000000000000000000000000",
			wantStatus:    http.StatusServiceUnavailable,
			wantCode:      "SERVICE_UNAVAILABLE",
		},
		{
			name:          "tlsnotary malformed address returns 503",
			mode:          "tlsnotary",
			notaryAddress: "not-an-address",
			wantStatus:    http.StatusServiceUnavailable,
			wantCode:      "SERVICE_UNAVAILABLE",
		},
		{
			name:          "tlsnotary empty URL returns 503",
			mode:          "tlsnotary",
			setNotaryURL:  true,
			notaryURL:     "",
			notaryAddress: "0x1111111111111111111111111111111111111111",
			wantStatus:    http.StatusServiceUnavailable,
			wantCode:      "SERVICE_UNAVAILABLE",
		},
		{
			name:          "tlsnotary valid config returns 501",
			mode:          "tlsnotary",
			setNotaryURL:  true,
			notaryURL:     "https://zk-notary:8443",
			notaryAddress: "0x1111111111111111111111111111111111111111",
			wantStatus:    http.StatusNotImplemented,
			wantCode:      "NOT_IMPLEMENTED",
		},
		{
			name:       "unsupported mode returns 500",
			mode:       "groth16-unknown",
			wantStatus: http.StatusInternalServerError,
			wantCode:   "INTERNAL_ERROR",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ZKTLS_MODE", tc.mode)
			t.Setenv("ZK_NOTARY_ADDRESS", tc.notaryAddress)
			if tc.setNotaryURL {
				t.Setenv("ZK_NOTARY_URL", tc.notaryURL)
			}

			r := httptest.NewRequest(http.MethodPost, "/prove", bytes.NewReader(body))
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantCode != "" && decodeErrorCode(t, rec) != tc.wantCode {
				t.Fatalf("code=%s want=%s", decodeErrorCode(t, rec), tc.wantCode)
			}
			if tc.wantStatus == http.StatusOK {
				var resp schema.ProofResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
					t.Fatalf("decode ProofResponse: %v", err)
				}
				if resp.Mode != "mock" || !resp.ValidLocally || !strings.HasPrefix(resp.ProofHex, "0x") {
					t.Fatalf("unexpected ProofResponse: %+v", resp)
				}
			}
		})
	}
}
