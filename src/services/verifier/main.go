// Command verifier resolves GitHub repositories to a pinned commit, waits for the confirmation of the developer
// and builds the verified snapshot, with its sourceDigest, that the analyzers read.
package main

import (
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"eth-adam/services/pkg/mtls"
)

const (
	serviceName  = "verifier"
	snapshotRoot = "/work/shared-snapshots"

	defaultMaxJobs = 2
	maxMaxJobs     = 16
	defaultTTL     = 15 * time.Minute
	shutdownGrace  = 8 * time.Second // docker stop kills the container after 10s
)

// parseMaxConcurrentJobs reads MAX_CONCURRENT_JOBS, the number of jobs downloaded and analysed at the same time
// (AC-EXT-CERT-04): 1 to 16, default 2. Beyond it, confirm answers 503 and the job keeps waiting for confirmation.
func parseMaxConcurrentJobs(raw string) int {
	if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= maxMaxJobs {
		return n
	}
	if raw != "" {
		log.Printf("[%s] MAX_CONCURRENT_JOBS must be between 1 and %d: using %d", serviceName, maxMaxJobs, defaultMaxJobs)
	}
	return defaultMaxJobs
}

// parseConfirmationTTL reads CONFIRMATION_TTL, a Go duration up to 24h (default 15m, as in oracle).
func parseConfirmationTTL(raw string) time.Duration {
	if d, err := time.ParseDuration(raw); err == nil && d >= time.Minute && d <= 24*time.Hour {
		return d
	}
	if raw != "" {
		log.Printf("[%s] CONFIRMATION_TTL must be between 1m and 24h: using %s", serviceName, defaultTTL)
	}
	return defaultTTL
}

// internalHTTPClient is the mTLS client for the other services. It never follows redirects.
func internalHTTPClient(useMTLS bool) (*http.Client, error) {
	transport := &http.Transport{Proxy: nil, TLSHandshakeTimeout: 5 * time.Second, IdleConnTimeout: 90 * time.Second}
	if useMTLS {
		cfg, err := mtls.LoadClientTLSConfig(os.Getenv("TLS_CERT_DIR"), serviceName)
		if err != nil {
			return nil, err
		}
		transport.TLSClientConfig = cfg
	}
	return &http.Client{Transport: transport, CheckRedirect: noRedirect}, nil
}

func main() {
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	client, err := internalHTTPClient(useMTLS)
	if err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	if err := removeLeftovers(snapshotRoot); err != nil {
		log.Fatalf("%s: snapshot volume: %v", serviceName, err)
	}
	oracle := &oracleClient{base: mtls.EnvOrDefault("ORACLE_URL", "https://oracle:8443"), http: client}
	v := newVerifier(newGitHubClient(), oracle, snapshotRoot,
		parseMaxConcurrentJobs(os.Getenv("MAX_CONCURRENT_JOBS")), parseConfirmationTTL(os.Getenv("CONFIRMATION_TTL")))

	err = mtls.ServeService(serviceName, mtls.EnvOrDefault("SERVICE_ADDR", ":8443"), useMTLS, v.routes(useMTLS))
	v.shutdown(shutdownGrace)
	if err != nil {
		log.Fatalf("%s exited: %v", serviceName, err)
	}
}
