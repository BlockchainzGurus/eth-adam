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
// routes exposes /healthz, read by the version sync of the verifier, and the generation route, restricted to it.
func (s *service) routes(useMTLS bool) http.Handler {
	var generate http.Handler = http.HandlerFunc(s.handleGenerate)
	if useMTLS {
		generate = mtls.RequireClientCN([]string{"verifier"}, generate)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /v1/sbom/generate", generate)
	mux.HandleFunc("GET /healthz", healthzHandler(s.engineVersion, s.rulesetHash))
	return mux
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
	if err := serve(mtls.EnvOrDefault("SERVICE_ADDR", ":8443"), useMTLS, s.routes(useMTLS)); err != nil {
		log.Fatalf("%s exited: %v", serviceName, err)
	}
}
