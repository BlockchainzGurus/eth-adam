package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
)

const (
	defaultProverTimeout  = 75 * time.Second
	defaultMonitorTimeout = 65 * time.Second
	defaultProverRetry    = 1 * time.Second
	maxUpstreamBodyBytes  = 1 << 20
)

var (
	errProverBusy             = errors.New("zk-prover temporarily unavailable")
	errMonitorSafetyViolation = errors.New("monitor safety violation")
	txHashRe                  = regexp.MustCompile(`^0x[0-9a-f]{64}$`)
)

type monitorSafetyError struct {
	reason string
}

func (e *monitorSafetyError) Error() string {
	if e.reason != "" {
		return e.reason
	}
	return errMonitorSafetyViolation.Error()
}

func (e *monitorSafetyError) Unwrap() error {
	return errMonitorSafetyViolation
}

type zkProverClient interface {
	Prove(ctx context.Context, req schema.ProofRequest) (schema.ProofArtifact, error)
}

type monitorClient interface {
	Enforce(ctx context.Context, req schema.MonitorEnforceRequest) (string, error)
	Revoke(ctx context.Context, certHash, reason, revokedBy string) (string, error)
	CertificateStatus(ctx context.Context, certHash string) (schema.MonitorCertificateStatus, error)
}

func newInternalHTTPClient(useMTLS bool, certDir string, timeout time.Duration) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if useMTLS {
		tlsCfg, err := mtls.LoadClientTLSConfig(certDir, "oracle")
		if err != nil {
			return nil, err
		}
		transport.TLSClientConfig = tlsCfg
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}, nil
}

func decodeHexBytes(name, raw string) ([]byte, error) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimPrefix(cleaned, "0x")
	cleaned = strings.TrimPrefix(cleaned, "0X")
	if cleaned == "" {
		return nil, fmt.Errorf("%s must not be empty", name)
	}
	decoded, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("invalid %s hex: %w", name, err)
	}
	return decoded, nil
}

type httpZKProverClient struct {
	baseURL    string
	httpClient *http.Client
	sem        chan struct{}
	retryDelay time.Duration
}

func newHTTPZKProverClient(baseURL string, httpClient *http.Client) *httpZKProverClient {
	return &httpZKProverClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: httpClient,
		sem:        make(chan struct{}, 1),
		retryDelay: defaultProverRetry,
	}
}

func (c *httpZKProverClient) waitRetry(ctx context.Context) error {
	delay := c.retryDelay
	if delay <= 0 {
		delay = defaultProverRetry
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *httpZKProverClient) doProveOnce(ctx context.Context, payload []byte) (schema.ProofArtifact, int, error) {
	//nolint:gosec // G704: baseURL is operator-configured and validated at startup.
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/prove", bytes.NewReader(payload))
	if err != nil {
		return schema.ProofArtifact{}, 0, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	//nolint:gosec // G704: baseURL is operator-configured and validated at startup.
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return schema.ProofArtifact{}, 0, fmt.Errorf("call zk-prover: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusServiceUnavailable {
		return schema.ProofArtifact{}, resp.StatusCode, errProverBusy
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBodyBytes))
	if err != nil {
		return schema.ProofArtifact{}, resp.StatusCode, fmt.Errorf("read zk-prover response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return schema.ProofArtifact{}, resp.StatusCode, fmt.Errorf("zk-prover returned HTTP %d", resp.StatusCode)
	}

	var parsed schema.ProofResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return schema.ProofArtifact{}, resp.StatusCode, fmt.Errorf("decode zk-prover response: %w", err)
	}
	if !parsed.ValidLocally {
		return schema.ProofArtifact{}, resp.StatusCode, errors.New("zk-prover reported valid_locally=false")
	}
	proofBytes, err := decodeHexBytes("proof_hex", parsed.ProofHex)
	if err != nil {
		return schema.ProofArtifact{}, resp.StatusCode, err
	}
	publicInputs, err := decodeHexBytes("public_inputs_hex", parsed.PublicInputsHex)
	if err != nil {
		return schema.ProofArtifact{}, resp.StatusCode, err
	}
	return schema.ProofArtifact{
		Mode:         parsed.Mode,
		ProofBytes:   proofBytes,
		PublicInputs: publicInputs,
		ValidLocally: parsed.ValidLocally,
	}, resp.StatusCode, nil
}

// Prove returns errProverBusy also when ctx ends before zk-prover accepted the work: no proof was tried.
func (c *httpZKProverClient) Prove(ctx context.Context, req schema.ProofRequest) (schema.ProofArtifact, error) {
	// Noir prover accepts a single concurrent proof (503 otherwise); serialize callers FIFO.
	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return schema.ProofArtifact{}, fmt.Errorf("%w: queued: %w", errProverBusy, ctx.Err())
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return schema.ProofArtifact{}, fmt.Errorf("encode proof request: %w", err)
	}

	artifact, status, err := c.doProveOnce(ctx, payload)
	if status != http.StatusServiceUnavailable {
		return artifact, err
	}
	if waitErr := c.waitRetry(ctx); waitErr != nil {
		return schema.ProofArtifact{}, fmt.Errorf("%w: %w", errProverBusy, waitErr)
	}
	artifact, _, err = c.doProveOnce(ctx, payload)
	return artifact, err
}

type httpMonitorClient struct {
	baseURL    string
	httpClient *http.Client
}

func newHTTPMonitorClient(baseURL string, httpClient *http.Client) *httpMonitorClient {
	return &httpMonitorClient{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: httpClient,
	}
}

func (c *httpMonitorClient) Enforce(ctx context.Context, req schema.MonitorEnforceRequest) (string, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return "", fmt.Errorf("encode monitor enforce request: %w", err)
	}

	//nolint:gosec // G704: baseURL is operator-configured and validated at startup.
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/monitor/enforce", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	//nolint:gosec // G704: baseURL is operator-configured and validated at startup.
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("call monitor enforce: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBodyBytes))
	if err != nil {
		return "", fmt.Errorf("read monitor response: %w", err)
	}
	if resp.StatusCode == http.StatusPreconditionFailed {
		var errResp struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &errResp)
		return "", &monitorSafetyError{reason: errResp.Error}
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("monitor returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Decision string `json:"decision"`
		TxHash   string `json:"txHash"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("decode monitor response: %w", err)
	}
	if parsed.Decision != "ALLOW_ANCHOR" {
		return "", fmt.Errorf("unexpected monitor decision: %q", parsed.Decision)
	}
	if !txHashRe.MatchString(parsed.TxHash) {
		return "", errors.New("monitor returned invalid txHash")
	}
	return parsed.TxHash, nil
}

func (c *httpMonitorClient) Revoke(ctx context.Context, certHash, reason, revokedBy string) (string, error) {
	payload, err := json.Marshal(map[string]string{
		"certHash":  certHash,
		"reason":    reason,
		"revokedBy": revokedBy,
	})
	if err != nil {
		return "", fmt.Errorf("encode monitor revoke request: %w", err)
	}

	//nolint:gosec // G704: baseURL is operator-configured and validated at startup.
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/monitor/revoke", bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	//nolint:gosec // G704: baseURL is operator-configured and validated at startup.
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("call monitor revoke: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBodyBytes))
	if err != nil {
		return "", fmt.Errorf("read monitor revoke response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("monitor revoke returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		Revoked bool   `json:"revoked"`
		TxHash  string `json:"txHash"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("decode monitor revoke response: %w", err)
	}
	if !parsed.Revoked {
		return "", errors.New("monitor reported revoked=false")
	}
	if !txHashRe.MatchString(parsed.TxHash) {
		return "", errors.New("monitor returned invalid revocation txHash")
	}
	return parsed.TxHash, nil
}

// CertificateStatus returns an error for anything that is not a definite answer.
func (c *httpMonitorClient) CertificateStatus(ctx context.Context, certHash string) (schema.MonitorCertificateStatus, error) {
	var none schema.MonitorCertificateStatus
	//nolint:gosec // G704: baseURL is operator-configured and validated at startup.
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/monitor/certificates/"+url.PathEscape(certHash), nil)
	if err != nil {
		return none, err
	}

	//nolint:gosec // G704: baseURL is operator-configured and validated at startup.
	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return none, fmt.Errorf("call monitor status: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBodyBytes))
	if err != nil {
		return none, fmt.Errorf("read monitor status response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return none, fmt.Errorf("monitor status returned HTTP %d", resp.StatusCode)
	}

	var status schema.MonitorCertificateStatus
	if err := json.Unmarshal(body, &status); err != nil {
		return none, fmt.Errorf("decode monitor status response: %w", err)
	}
	switch status.Status {
	case schema.AnchorAbsent, schema.AnchorPending:
		return schema.MonitorCertificateStatus{Status: status.Status}, nil
	case schema.AnchorRegistered:
	default:
		return none, fmt.Errorf("monitor returned unknown status %q", status.Status)
	}
	if !txHashRe.MatchString(status.TxHash) {
		return none, errors.New("monitor returned REGISTERED with an invalid txHash")
	}
	if status.Revoked && !txHashRe.MatchString(status.RevocationTxHash) {
		return none, errors.New("monitor returned a revocation with an invalid txHash")
	}
	return status, nil
}
