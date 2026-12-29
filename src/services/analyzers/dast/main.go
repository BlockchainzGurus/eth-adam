// Command dast-analyzer runs OWASP ZAP against the web application of a repository, started in the dast-target
// sandbox, and signs the DAST attestation.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/mtls"
)

const (
	serviceName = "dast-analyzer"
	// prSetDumpable is PR_SET_DUMPABLE of prctl(2).
	prSetDumpable = 4
)

// hideProcess closes /proc/<pid> and ptrace of this process, which holds the signing key, to ZAP (same UID).
func hideProcess() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// confinementMode is fail-closed: without Landlock the service starts only with an explicit override.
func confinementMode(abi int, override string) (string, error) {
	if abi >= minLandlockABI {
		return fmt.Sprintf("landlock-abi%d", abi), nil
	}
	if override == "true" {
		log.Printf("WARNING: Landlock not available (ABI %d) and ALLOW_UNCONFINED_ZAP=true: ZAP can read the signing key and the snapshots", abi)
		return unconfined, nil
	}
	return "", fmt.Errorf("the kernel offers Landlock ABI %d, at least %d is needed to confine ZAP (ALLOW_UNCONFINED_ZAP=true to accept the risk)", abi, minLandlockABI)
}

func httpURL(key, fallback string) (*url.URL, error) {
	u, err := url.Parse(mtls.EnvOrDefault(key, fallback))
	if err != nil || u.Scheme != "http" || u.Port() == "" {
		return nil, fmt.Errorf("%s must be http://host:port", key)
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// newAnalyzer loads the signing key, checks the confinement and computes engineVersion and rulesetHash.
func newAnalyzer(ctx context.Context) (*analyzer, error) {
	a := &analyzer{
		snapshotRoot: mtls.EnvOrDefault("SNAPSHOT_ROOT", "/work/shared-snapshots"),
		limits:       defaultLimits,
		timeout:      analysisTimeout,
		minAnalysis:  minAnalysisTime,
		tolerance:    queueTolerance,
		slot:         make(chan struct{}, 1),
	}
	var err error
	if a.key, err = crypto.LoadEd25519PrivateKey(os.Getenv("SIGNING_KEY_PATH")); err != nil {
		return nil, err
	}
	control, err := httpURL("DAST_TARGET_URL", "http://dast-target:8081")
	if err != nil {
		return nil, err
	}
	if a.appURL, err = httpURL("DAST_TARGET_APP_URL", "http://dast-target:8000"); err != nil {
		return nil, err
	}
	a.target = newTargetClient(control)
	if a.confinement, err = confinementMode(landlockABI(), os.Getenv("ALLOW_UNCONFINED_ZAP")); err != nil {
		return nil, err
	}
	jars, err := filepath.Glob("/zap/zap-*.jar")
	if err != nil || len(jars) != 1 {
		return nil, errors.New("ZAP jar not found")
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	z := &zapScanner{
		run: execRunner, self: self, java: "/opt/java/openjdk/bin/java", jar: jars[0],
		workRoot: os.TempDir(), confined: a.confinement != unconfined, timeout: zapTimeout,
	}
	a.scanner = z
	if a.engineVersion, err = z.version(ctx); err != nil {
		return nil, err
	}
	a.rulesetHash, err = rulesetHash("/zap/plugin")
	return a, err
}

// routes exposes /healthz and the analysis route, restricted to the verifier.
func (a *analyzer) routes(useMTLS bool) http.Handler {
	var analyze http.Handler = http.HandlerFunc(a.handleAnalyze)
	if useMTLS {
		analyze = mtls.RequireClientCN([]string{"verifier"}, analyze)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /v1/analyze/dast", analyze)
	return mtls.HealthMux(serviceName, a.health, mux)
}

// health adds the fields of InternalHealthResponse to GET /healthz.
func (a *analyzer) health() map[string]string {
	return map[string]string{"engineVersion": a.engineVersion, "rulesetHash": a.rulesetHash}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == confinedCommand {
		log.Fatalf("%s: %v", confinedCommand, runConfined(os.Args[2:]))
	}
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	if err := hideProcess(); err != nil {
		log.Fatalf("%s: PR_SET_DUMPABLE: %v", serviceName, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	a, err := newAnalyzer(ctx)
	cancel()
	if err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	log.Printf("[%s] engineVersion=%s rulesetHash=%s confinement=%s", serviceName, a.engineVersion, a.rulesetHash, a.confinement)
	if err := serve(mtls.EnvOrDefault("SERVICE_ADDR", ":8443"), useMTLS, a.target.base.Host, a.routes(useMTLS)); err != nil {
		log.Fatalf("%s exited: %v", serviceName, err)
	}
}
