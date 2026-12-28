package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"eth-adam/services/pkg/mtls"
)

// TODO(track3): mtls.ServeService registers a fixed GET /healthz without engineVersion and rulesetHash
// (InternalHealthResponse). Until pkg/mtls accepts them, this file serves the service itself with the
// same TLS configuration and timeouts (same copy in sast-analyzer).

func healthzHandler(engine, ruleset string) http.HandlerFunc {
	body, _ := json.Marshal(map[string]string{ // a map of strings cannot fail to encode
		"status": "ok", "service": serviceName, "engineVersion": engine, "rulesetHash": ruleset,
	})
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}
}

// localAddrs returns every address of this host except the ones of the interface that reaches peer: the
// untrusted application lives on that network and must find nothing listening there.
func localAddrs(peer string) ([]net.IP, error) {
	conn, err := net.Dial("udp", peer) // no packet is sent
	if err != nil {
		return nil, err
	}
	facing := conn.LocalAddr().(*net.UDPAddr).IP
	_ = conn.Close()
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	found := false
	for _, itf := range interfaces {
		addrs, err := itf.Addrs()
		if err != nil {
			return nil, err
		}
		var ips []net.IP
		excluded := false
		for _, addr := range addrs {
			if n, ok := addr.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() {
				ips = append(ips, n.IP)
				excluded = excluded || n.IP.Equal(facing)
			}
		}
		if excluded {
			found = true
			continue
		}
		out = append(out, ips...)
	}
	if !found || len(out) == 0 {
		return nil, errors.New("interface of the sandbox network not identified")
	}
	return out, nil
}

// listen binds addr on every address outside the sandbox network. dast-target may be restarting: its name is
// resolvable again within seconds.
func listen(addr, sandboxHost string) ([]net.Listener, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
		if ips, err = localAddrs(sandboxHost); err == nil {
			break
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("sandbox network: %w", err)
		}
	}
	var out []net.Listener
	for _, ip := range ips {
		l, err := net.Listen("tcp", net.JoinHostPort(ip.String(), port))
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

func serve(addr string, useMTLS bool, sandboxHost string, handler http.Handler) error {
	writeTimeout, err := time.ParseDuration(mtls.EnvOrDefault("HTTP_WRITE_TIMEOUT", "330s"))
	if err != nil {
		return err
	}
	srv := &http.Server{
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
	listeners, err := listen(addr, sandboxHost)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	failed := make(chan error, len(listeners))
	for _, l := range listeners {
		go func() {
			log.Printf("[%s] listening on %s (tls=%v)", serviceName, l.Addr(), useMTLS)
			if useMTLS {
				failed <- srv.ServeTLS(l, "", "")
				return
			}
			failed <- srv.Serve(l)
		}()
	}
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
