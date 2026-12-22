package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"eth-adam/services/pkg/mtls"
)

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8080")
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("gateway: %v", err)
	}

	client := &http.Client{Timeout: 30 * time.Second}
	if useMTLS {
		tlsConfig, err := mtls.LoadClientTLSConfig(os.Getenv("TLS_CERT_DIR"), "gateway")
		if err != nil {
			log.Fatalf("gateway: load client mTLS configuration: %v", err)
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = tlsConfig
		client.Transport = transport
	}

	server, err := newGatewayServer(
		mtls.EnvOrDefault("AUTH_SERVICE_URL", "https://auth:8443"),
		mtls.EnvOrDefault("VERIFIER_SERVICE_URL", "https://verifier:8443"),
		mtls.EnvOrDefault("ORACLE_SERVICE_URL", "https://oracle:8443"),
		client,
	)
	if err != nil {
		log.Fatalf("gateway: %v", err)
	}

	// Caddy terminates HTTPS at the edge; gateway only talks plaintext to Caddy
	// on edge-net. Connections to auth/verifier/oracle use the mTLS client above.
	root := http.NewServeMux()
	root.Handle("/", server.routes())
	if err := mtls.ServeService("gateway", addr, false, root); err != nil {
		log.Fatalf("gateway exited: %v", err)
	}
}
