package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

// nonceHeader proves to dast-analyzer that a response came through this container while it was running its job.
const nonceHeader = "X-Eth-Adam-Nonce"

// relayErrorHeader marks the 502 answers written by the relay, not by the application.
const relayErrorHeader = "X-Eth-Adam-Relay-Error"

// relay serves :8000 for the whole life of the container, so that no process of a job can bind it, and forwards
// to the application on loopback.
func (s *sandbox) relay() http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: s.appAddr})
			r.Out.Host = r.In.Host
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Set(nonceHeader, s.currentNonce()) // replaces a value written by the application
			resp.Header.Del(relayErrorHeader)
			return nil
		},
		ErrorHandler: s.relayError,
		ErrorLog:     log.New(discard{}, "", 0), // the texts come from the application
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			ResponseHeaderTimeout: 20 * time.Second,
			MaxIdleConnsPerHost:   8,
			DisableCompression:    true,
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.currentNonce() == "" {
			http.Error(w, "no application", http.StatusServiceUnavailable)
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func (s *sandbox) currentNonce() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nonce
}

func (s *sandbox) relayError(w http.ResponseWriter, _ *http.Request, err error) {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" && !errors.Is(err, context.Canceled) {
		s.mu.Lock()
		s.connectErrors++
		s.mu.Unlock()
	}
	w.Header().Set(nonceHeader, s.currentNonce())
	w.Header().Set(relayErrorHeader, "1")
	w.WriteHeader(http.StatusBadGateway)
}
