// Command llm-analyzer reviews the sources of a job with a language model, after stripping comments and literals and
// screening the whole payload with a local guardrail, and signs the LLM attestation.
package main

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/mtls"
)

const serviceName = "llm-analyzer"

// parseThreshold reads GUARDRAIL_INJECTION_THRESHOLD. NaN or a value above 1 would never block anything.
func parseThreshold(raw string) (float64, error) {
	if raw == "" {
		return 0.5, nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil || !(v > 0 && v <= 1) {
		return 0, errors.New("GUARDRAIL_INJECTION_THRESHOLD must be greater than 0 and at most 1")
	}
	return v, nil
}

// parseLocalLimit reads LOCAL_LLM_MAX_PAYLOAD_BYTES, to be lowered to what fits in the context of the local model.
func parseLocalLimit(raw string) (int, error) {
	if raw == "" {
		return maxPayloadBytes, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1024 || n > maxPayloadBytes {
		return 0, fmt.Errorf("LOCAL_LLM_MAX_PAYLOAD_BYTES must be between 1024 and %d", maxPayloadBytes)
	}
	return n, nil
}

// loadBackends reads the configuration of the models. An unset backend is allowed, a half-configured one is not.
func loadBackends(getenv func(string) string) (backends, error) {
	b := backends{allowGeminiPrivate: getenv("ALLOW_GEMINI_PRIVATE_REPOS") == "true"}
	if key := getenv("GEMINI_API_KEY"); key != "" && !strings.HasPrefix(key, "CHANGE_ME") {
		model := getenv("GEMINI_MODEL")
		if model == "" {
			model = "gemini-3.5-flash-lite"
		}
		g, err := newGeminiBackend(key, model)
		if err != nil {
			return b, err
		}
		b.gemini = g
	}
	baseURL, model := getenv("LOCAL_LLM_BASE_URL"), getenv("LOCAL_LLM_MODEL")
	if baseURL == "" && model == "" {
		return b, nil
	}
	l, err := newLocalBackend(baseURL, model)
	if err != nil {
		return b, err
	}
	b.local = l
	return b, nil
}

// newAnalyzer loads keys and configuration; any failure is fatal.
func newAnalyzer(getenv func(string) string) (*analyzer, error) {
	a := &analyzer{budget: defaultBudget, now: time.Now, slot: make(chan struct{}, 1)}
	var err error
	if a.key, err = crypto.LoadEd25519PrivateKey(getenv("SIGNING_KEY_PATH")); err != nil {
		return nil, err
	}
	if a.sastKey, err = crypto.LoadEd25519PublicKey(getenv("SAST_PUBLIC_KEY_PATH")); err != nil {
		return nil, err
	}
	if a.threshold, err = parseThreshold(getenv("GUARDRAIL_INJECTION_THRESHOLD")); err != nil {
		return nil, err
	}
	if a.localLimit, err = parseLocalLimit(getenv("LOCAL_LLM_MAX_PAYLOAD_BYTES")); err != nil {
		return nil, err
	}
	if a.backends, err = loadBackends(getenv); err != nil {
		return nil, err
	}
	baseURL := getenv("GUARDRAIL_BASE_URL")
	if baseURL == "" {
		baseURL = "http://host.docker.internal:11435/v1"
	}
	if err = checkBaseURL(baseURL); err != nil {
		return nil, fmt.Errorf("GUARDRAIL_BASE_URL: %w", err)
	}
	if a.guardrailModel = getenv("GUARDRAIL_MODEL"); a.guardrailModel == "" {
		a.guardrailModel = "mistralai/Shieldstral-1.0-3B"
	}
	if !validModelName(engineGuardrailPrefix + a.guardrailModel) {
		return nil, errors.New("GUARDRAIL_MODEL is not valid or too long")
	}
	a.guardrail = NewOpenAIGuardrailClient(baseURL, a.guardrailModel)
	a.rulesetHash = rulesetHash(a.guardrailModel, a.threshold, a.backends, a.localLimit)
	return a, nil
}

// routes exposes the analysis route, restricted to the verifier. /healthz is added by pkg/mtls.
func (a *analyzer) routes(useMTLS bool) *http.ServeMux {
	var analyze http.Handler = http.HandlerFunc(a.handleAnalyze)
	if useMTLS {
		analyze = mtls.RequireClientCN([]string{"verifier"}, analyze)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /v1/analyze/llm", analyze)
	return mux
}

// health answers with the model reported by the backend. Until the first answer the exact version is unknown and
// engineVersion is omitted: the configured name would look like a new version to oracle after every restart.
func (a *analyzer) health() map[string]string {
	health := map[string]string{"rulesetHash": a.rulesetHash}
	if v := a.engineVersion(); v != "" {
		health["engineVersion"] = v
	}
	return health
}

func main() {
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	a, err := newAnalyzer(os.Getenv)
	if err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	b := a.backends
	log.Printf("[%s] rulesetHash=%s gemini=%t local=%t geminiForPrivateRepos=%t", serviceName,
		a.rulesetHash, b.gemini != nil, b.local != nil, b.allowGeminiPrivate)
	if b.gemini == nil && b.local == nil {
		log.Printf("[%s] no model configured: every analysis will be ERROR", serviceName)
	}
	if err := mtls.SetWriteTimeoutDefault(375 * time.Second); err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	if err := mtls.ServeServiceWithHealth(serviceName, addr, useMTLS, a.health, a.routes(useMTLS)); err != nil {
		log.Fatalf("%s exited: %v", serviceName, err)
	}
}
