// Package mtls provides strict mutual TLS helpers (TLS 1.3 for the control plane, a dedicated
// TLS 1.2 listener for the zk-prover bundle fetch) and the shared HTTP server lifecycle.
package mtls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	apierr "eth-adam/services/pkg/errors"
)

// maxBundleBodyBytes bounds the buffered response of the TLS 1.2 bundle listener. It stays below
// MAX_RECV_DATA (32 KiB) of zk-notary, response headers included: a larger bundle could never be notarized.
const maxBundleBodyBytes = 30 << 10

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

// LoadTLS12BundleServerConfig loads the server configuration of the dedicated bundle listener.
// The MPC-TLS engine of zk-prover only speaks TLS 1.2 (AES-128-GCM), so this is the single place where
// the TLS 1.3 floor is lowered: the version is pinned to exactly 1.2, the cipher suites to ECDHE + AES-128-GCM
// and the client certificate is mandatory (CN authorization is enforced by NewBundleServer).
func LoadTLS12BundleServerConfig(certDir, serviceName string) (*tls.Config, error) {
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
	// #nosec G402 -- TLS 1.2 is deliberate: the MPC-TLS engine of zk-prover cannot speak TLS 1.3; the scope is a
	// single read-only route, with pinned AEAD suites and mandatory client certificate + CN check.
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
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

// RequireMTLSOrDevOverride decides whether an internal service must serve mTLS. It is fail-closed:
// with TLS_CERT_DIR set it returns true; with TLS_CERT_DIR empty it returns an error unless
// ALLOW_INSECURE_DEV_HTTP is exactly "true" (unit tests and throwaway local runs only).
func RequireMTLSOrDevOverride() (bool, error) {
	if os.Getenv("TLS_CERT_DIR") != "" {
		return true, nil
	}
	if os.Getenv("ALLOW_INSECURE_DEV_HTTP") == "true" {
		log.Print("WARNING: TLS_CERT_DIR is empty and ALLOW_INSECURE_DEV_HTTP=true: serving plaintext HTTP (development only)")
		return false, nil
	}
	return false, errors.New("TLS_CERT_DIR is not set: refusing to serve plaintext HTTP (ALLOW_INSECURE_DEV_HTTP=true is for local development only)")
}

// EnvOrDefault returns the environment variable value or fallback if unset/empty.
func EnvOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func durationEnvOrDefault(key string, fallback time.Duration) time.Duration {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil || parsed <= 0 {
		return fallback
	}
	return parsed
}

// RequireClientCN enforces a fail-closed mTLS CommonName allowlist on internal endpoints.
func RequireClientCN(allowedCNs []string, next http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedCNs))
	for _, cn := range allowedCNs {
		allowed[cn] = struct{}{}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
			apierr.WritePublic(w, http.StatusForbidden, "FORBIDDEN", "Certificato client mTLS richiesto.", nil)
			return
		}
		cn := r.TLS.VerifiedChains[0][0].Subject.CommonName
		if _, ok := allowed[cn]; !ok {
			apierr.WritePublic(w, http.StatusForbidden, "FORBIDDEN", "Identità servizio non autorizzata.", nil)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// NewServer builds an http.Server with the shared timeouts of every eth-adam service.
func NewServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       durationEnvOrDefault("HTTP_READ_TIMEOUT", 30*time.Second),
		WriteTimeout:      durationEnvOrDefault("HTTP_WRITE_TIMEOUT", 60*time.Second),
		IdleTimeout:       90 * time.Second,
	}
}

// SetWriteTimeoutDefault sets HTTP_WRITE_TIMEOUT for a service whose requests outlast the shared default. A value
// set by the operator wins, but it must be a positive duration: the shared default would truncate the answers.
func SetWriteTimeoutDefault(fallback time.Duration) error {
	raw := os.Getenv("HTTP_WRITE_TIMEOUT")
	if raw == "" {
		return os.Setenv("HTTP_WRITE_TIMEOUT", fallback.String())
	}
	if parsed, err := time.ParseDuration(raw); err != nil || parsed <= 0 {
		return fmt.Errorf("HTTP_WRITE_TIMEOUT must be a positive duration, got %q", raw)
	}
	return nil
}

// bufferedResponse captures a handler response so that it can be re-sent with an explicit Content-Length.
type bufferedResponse struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	overflow bool
}

func (b *bufferedResponse) Header() http.Header { return b.header }

func (b *bufferedResponse) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}

func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	if b.body.Len()+len(p) > maxBundleBodyBytes {
		b.overflow = true
		return 0, errors.New("response exceeds the buffered response limit")
	}
	return b.body.Write(p)
}

// withContentLength buffers the whole response and sends it with an explicit Content-Length, never
// chunked: the MPC-TLS transcript checked by zk-notary rejects Transfer-Encoding. It also covers
// the error responses produced by the CN check and by the mux.
func withContentLength(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := &bufferedResponse{header: make(http.Header)}
		next.ServeHTTP(buf, r)
		if buf.overflow {
			apierr.WritePublic(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Risposta troppo grande.", nil)
			return
		}
		status := buf.status
		if status == 0 {
			status = http.StatusOK
		}
		for k, v := range buf.header {
			w.Header()[k] = v
		}
		w.Header().Del("Transfer-Encoding")
		w.Header().Set("Content-Length", strconv.Itoa(buf.body.Len()))
		w.WriteHeader(status)
		_, _ = w.Write(buf.body.Bytes())
	})
}

// NewBundleServer builds (without starting it) the dedicated TLS 1.2 listener of oracle that serves
// the read-only verification bundle to zk-prover. The server exposes exactly one route (pattern, e.g.
// "GET /v1/oracle/jobs/{jobId}/verification-bundle"), only to the allowed client CNs, over HTTP/1.1
// with an explicit Content-Length on every response. Anything else answers 403/404/405.
func NewBundleServer(addr, certDir, serviceName string, allowedCNs []string, pattern string, handler http.Handler) (*http.Server, error) {
	if len(allowedCNs) == 0 {
		return nil, errors.New("bundle listener requires at least one allowed client CN")
	}
	tlsCfg, err := LoadTLS12BundleServerConfig(certDir, serviceName)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(pattern, handler)
	// CN check first: an unauthorized client learns nothing about which routes exist.
	srv := NewServer(addr, withContentLength(RequireClientCN(allowedCNs, mux)))
	srv.TLSConfig = tlsCfg
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetHTTP1(true)
	return srv, nil
}

// listener is one HTTP server managed by runListeners.
type listener struct {
	label string
	srv   *http.Server
	tls   bool
}

// runListeners starts every listener and blocks until ctx is cancelled or one of them stops.
// A listener that stops before the shutdown is fatal: the others are shut down gracefully and the
// error is returned, so that the process exits instead of running half-exposed.
func runListeners(ctx context.Context, serviceName string, listeners []listener) error {
	errCh := make(chan error, len(listeners))
	var serving sync.WaitGroup
	for _, l := range listeners {
		serving.Add(1)
		go func() {
			defer serving.Done()
			log.Printf("[%s] %s listening on %s (tls=%v)", serviceName, l.label, l.srv.Addr, l.tls)
			var err error
			if l.tls {
				err = l.srv.ListenAndServeTLS("", "")
			} else {
				err = l.srv.ListenAndServe()
			}
			errCh <- fmt.Errorf("%s listener: %w", l.label, err)
		}()
	}

	var result error
	select {
	case <-ctx.Done():
	case err := <-errCh:
		result = err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	for _, l := range listeners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.srv.Shutdown(shutdownCtx); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("%s shutdown: %w", l.label, err))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	serving.Wait() // every listener is closed when we return, even one that was still starting
	return errors.Join(append(errs, result)...)
}

// HealthMux registers GET /healthz on mux (a new one when nil) and returns it. The fields of health, which may be nil,
// are added to status and service; health is called for each request.
func HealthMux(serviceName string, health func() map[string]string, mux *http.ServeMux) *http.ServeMux {
	if mux == nil {
		mux = http.NewServeMux()
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if health == nil {
			_, _ = fmt.Fprintf(w, `{"status":"ok","service":%q}`, serviceName)
			return
		}
		fields := map[string]string{}
		maps.Copy(fields, health())
		fields["status"], fields["service"] = "ok", serviceName
		body, _ := json.Marshal(fields) // a map of strings cannot fail to encode
		_, _ = w.Write(body)
	})
	return mux
}

func mainListener(serviceName, addr string, useMTLS bool, handler http.Handler) (listener, error) {
	srv := NewServer(addr, handler)
	if useMTLS {
		certDir := os.Getenv("TLS_CERT_DIR")
		if certDir == "" {
			return listener{}, errors.New("TLS_CERT_DIR must be set when mTLS is enabled")
		}
		tlsCfg, err := LoadServerTLSConfig(certDir, serviceName)
		if err != nil {
			return listener{}, err
		}
		srv.TLSConfig = tlsCfg
	}
	return listener{label: "main", srv: srv, tls: useMTLS}, nil
}

// ServeService runs an HTTP/mTLS microservice with a shared /healthz route and graceful shutdown.
func ServeService(serviceName, addr string, useMTLS bool, mux *http.ServeMux) error {
	return ServeServiceWithBundle(serviceName, addr, useMTLS, mux, nil)
}

// ServeServiceWithHealth runs the service like ServeService, adding the fields of health to GET /healthz.
func ServeServiceWithHealth(serviceName, addr string, useMTLS bool, health func() map[string]string, mux *http.ServeMux) error {
	return serveListeners(serviceName, addr, useMTLS, HealthMux(serviceName, health, mux), nil)
}

// ServeServiceWithBundle runs the service like ServeService and, when bundle is not nil, the TLS 1.2
// listener built by NewBundleServer next to it. If either listener stops, the process-level error is
// returned (callers log.Fatal); on SIGINT/SIGTERM both listeners shut down gracefully.
// The bundle listener is TLS-only by construction: a server without TLS, or without mandatory verified
// client certificates, is refused.
func ServeServiceWithBundle(serviceName, addr string, useMTLS bool, mux *http.ServeMux, bundle *http.Server) error {
	return serveListeners(serviceName, addr, useMTLS, HealthMux(serviceName, nil, mux), bundle)
}

func serveListeners(serviceName, addr string, useMTLS bool, handler http.Handler, bundle *http.Server) error {
	primary, err := mainListener(serviceName, addr, useMTLS, handler)
	if err != nil {
		return err
	}
	listeners := []listener{primary}
	if bundle != nil {
		if bundle.TLSConfig == nil || bundle.TLSConfig.ClientAuth != tls.RequireAndVerifyClientCert {
			return errors.New("bundle listener must be TLS with mandatory, verified client certificates")
		}
		listeners = append(listeners, listener{label: "bundle", srv: bundle, tls: true})
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return runListeners(ctx, serviceName, listeners)
}
