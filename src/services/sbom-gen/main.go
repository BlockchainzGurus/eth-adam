// Command sbom-gen builds the CycloneDX SBOM of a snapshot, checks that its dependencies are pinned,
// flags vendored code and scans the SBOM for known vulnerabilities, without network access.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"time"

	"eth-adam/services/pkg/mtls"
)

const serviceName = "sbom-gen"

// routes exposes the generation route, restricted to the verifier. /healthz is added by pkg/mtls.
func (s *service) routes(useMTLS bool) *http.ServeMux {
	var generate http.Handler = http.HandlerFunc(s.handleGenerate)
	if useMTLS {
		generate = mtls.RequireClientCN([]string{"verifier"}, generate)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /v1/sbom/generate", generate)
	return mux
}

// health adds the fields of InternalHealthResponse to GET /healthz.
func (s *service) health() map[string]string {
	return map[string]string{"engineVersion": s.engineVersion, "rulesetHash": s.rulesetHash}
}

func main() {
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	s, err := newService(ctx, os.Getenv, execRunner)
	cancel()
	if err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	log.Printf("[%s] engineVersion=%s rulesetHash=%s", serviceName, s.engineVersion, s.rulesetHash)
	if s.staleDB() {
		log.Printf("[%s] WARNING: the Trivy database (%s) is older than %s: every verdict will be ERROR; rebuild the image",
			serviceName, s.dbUpdatedAt.Format(time.RFC3339), s.dbMaxAge)
	}
	if err := mtls.SetWriteTimeoutDefault(150 * time.Second); err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	if err := mtls.ServeServiceWithHealth(serviceName, addr, useMTLS, s.health, s.routes(useMTLS)); err != nil {
		log.Fatalf("%s exited: %v", serviceName, err)
	}
}
