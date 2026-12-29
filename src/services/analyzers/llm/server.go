package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"eth-adam/services/pkg/mtls"
)

// TODO(track3): mtls.ServeService registers a fixed GET /healthz without engineVersion and rulesetHash
// (InternalHealthResponse). Until pkg/mtls accepts them, this file serves the service itself with the
// same TLS configuration and timeouts.

// healthzHandler answers with the model reported by the backend. Until the first answer the exact version is unknown and
// engineVersion is omitted: the configured name would look like a new version to oracle after every restart.
func healthzHandler(engine func() string, ruleset string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		health := map[string]string{"status": "ok", "service": serviceName, "rulesetHash": ruleset}
		if v := engine(); v != "" {
			health["engineVersion"] = v
		}
		_ = json.NewEncoder(w).Encode(health)
	}
}

func serve(addr string, useMTLS bool, handler http.Handler) error {
	writeTimeout, err := time.ParseDuration(mtls.EnvOrDefault("HTTP_WRITE_TIMEOUT", "150s"))
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       90 * time.Second,
	}
	if useMTLS {
		if srv.TLSConfig, err = mtls.LoadServerTLSConfig(os.Getenv("TLS_CERT_DIR"), serviceName); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, 1)
	go func() {
		log.Printf("[%s] listening on %s (tls=%v)", serviceName, addr, useMTLS)
		if useMTLS {
			failed <- srv.ListenAndServeTLS("", "")
			return
		}
		failed <- srv.ListenAndServe()
	}()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
