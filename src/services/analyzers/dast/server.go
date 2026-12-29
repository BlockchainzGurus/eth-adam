package main

import (
	"context"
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
	if err := mtls.SetWriteTimeoutDefault(330 * time.Second); err != nil {
		return err
	}
	srv := mtls.NewServer("", handler)
	if useMTLS {
		var err error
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
