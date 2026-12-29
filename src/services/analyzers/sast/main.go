package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/mtls"
)

const serviceName = "sast-analyzer"

// newAnalyzer loads the signing key and computes engineVersion and rulesetHash; any failure is fatal.
func newAnalyzer(ctx context.Context) (*analyzer, error) {
	a := &analyzer{
		snapshotRoot: mtls.EnvOrDefault("SNAPSHOT_ROOT", "/work/shared-snapshots"),
		workRoot:     os.TempDir(),
		rulesDir:     mtls.EnvOrDefault("SEMGREP_RULES_DIR", "/opt/semgrep-rules"),
		banditINI:    mtls.EnvOrDefault("BANDIT_INI", "/opt/bandit.ini"),
		limits:       defaultLimits,
		timeout:      analysisTimeout,
		minAnalysis:  minAnalysisTime,
		tolerance:    queueTolerance,
		run:          execRunner,
		slot:         make(chan struct{}, 1),
	}
	var err error
	if a.key, err = crypto.LoadEd25519PrivateKey(os.Getenv("SIGNING_KEY_PATH")); err != nil {
		return nil, err
	}
	if a.engineVersion, err = engineVersion(ctx, a.run); err != nil {
		return nil, err
	}
	rules, err := crypto.ComputeSourceDigest(a.rulesDir)
	if err != nil {
		return nil, fmt.Errorf("digest semgrep rules: %w", err)
	}
	// #nosec G304 G703 -- operator variable BANDIT_INI
	ini, err := os.ReadFile(a.banditINI)
	if err != nil {
		return nil, fmt.Errorf("read bandit ini: %w", err)
	}
	a.rulesetHash = rulesetHash(rules, ini)
	// Without bash rules, renaming shell scripts to .sh would only pretend to cover them.
	info, err := os.Stat(filepath.Join(a.rulesDir, "bash"))
	a.bashRules = err == nil && info.IsDir()
	return a, nil
}

// routes exposes the analysis route, restricted to the verifier. /healthz is added by pkg/mtls.
func (a *analyzer) routes(useMTLS bool) *http.ServeMux {
	var analyze http.Handler = http.HandlerFunc(a.handleAnalyze)
	if useMTLS {
		analyze = mtls.RequireClientCN([]string{"verifier"}, analyze)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /v1/analyze/sast", analyze)
	return mux
}

// health adds the fields of InternalHealthResponse to GET /healthz.
func (a *analyzer) health() map[string]string {
	return map[string]string{"engineVersion": a.engineVersion, "rulesetHash": a.rulesetHash}
}

func main() {
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	a, err := newAnalyzer(ctx)
	cancel()
	if err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	log.Printf("[%s] engineVersion=%s rulesetHash=%s", serviceName, a.engineVersion, a.rulesetHash)
	if err := mtls.SetWriteTimeoutDefault(330 * time.Second); err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	if err := mtls.ServeServiceWithHealth(serviceName, addr, useMTLS, a.health, a.routes(useMTLS)); err != nil {
		log.Fatalf("%s exited: %v", serviceName, err)
	}
}
