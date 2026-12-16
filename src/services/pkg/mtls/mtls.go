// Package mtls provides strict TLS 1.3 mutual TLS helpers and shared HTTP server lifecycle.
package mtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func loadCAPool(certDir string) (*x509.CertPool, error) {
	caPath := filepath.Join(filepath.Clean(certDir), "ca.crt")
	// #nosec G304 G703 -- certDir comes from operator TLS_CERT_DIR and filename is constant "ca.crt"
	caBytes, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("read ca.crt: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, errors.New("invalid ca.crt PEM")
	}
	return pool, nil
}

// LoadServerTLSConfig loads an mTLS server configuration enforcing TLS 1.3 and client cert verification.
func LoadServerTLSConfig(certDir, serviceName string) (*tls.Config, error) {
	pool, err := loadCAPool(certDir)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(certDir, serviceName+".crt"),
		filepath.Join(certDir, serviceName+".key"),
	)
	if err != nil {
		return nil, fmt.Errorf("load server keypair for %s: %w", serviceName, err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil
}

// LoadClientTLSConfig loads an mTLS client configuration for calling internal services.
func LoadClientTLSConfig(certDir, serviceName string) (*tls.Config, error) {
	pool, err := loadCAPool(certDir)
	if err != nil {
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(certDir, serviceName+".crt"),
		filepath.Join(certDir, serviceName+".key"),
	)
	if err != nil {
		return nil, fmt.Errorf("load client keypair for %s: %w", serviceName, err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
	}, nil
}

// EnvOrDefault returns the environment variable value or fallback if unset/empty.
func EnvOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// ServeService runs an HTTP/mTLS microservice with a shared /healthz route and graceful shutdown.
func ServeService(serviceName, addr string, useMTLS bool, mux *http.ServeMux) error {
	if mux == nil {
		mux = http.NewServeMux()
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"ok","service":%q}`, serviceName)
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	if useMTLS {
		certDir := os.Getenv("TLS_CERT_DIR")
		if certDir == "" {
			return errors.New("TLS_CERT_DIR must be set when mTLS is enabled")
		}
		tlsCfg, err := LoadServerTLSConfig(certDir, serviceName)
		if err != nil {
			return err
		}
		srv.TLSConfig = tlsCfg
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[%s] listening on %s (mTLS=%v)", serviceName, addr, useMTLS)
		if useMTLS {
			errCh <- srv.ListenAndServeTLS("", "")
		} else {
			errCh <- srv.ListenAndServe()
		}
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
