package main

import (
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"sync"
	"time"
)

const (
	nonceHeader      = "X-Eth-Adam-Nonce"
	relayErrorHeader = "X-Eth-Adam-Relay-Error"

	maxResponseBody = 4 << 20
	maxCoverageURLs = 2000
)

var errNonce = errors.New("response without the nonce of the job")

// coverage is what the relay saw. It is part of the signed report.
type coverage struct {
	Requests        int      `json:"requests"`
	Answers         int      `json:"answers"`       // answers of the application
	UsefulAnswers   int      `json:"usefulAnswers"` // with a status below 400
	TransportErrors int      `json:"transportErrors"`
	Blocked         int      `json:"blockedRequests"` // towards any other host
	NonceErrors     int      `json:"nonceErrors"`
	URLs            []string `json:"urls"` // method and path, without parameters
}

// checkedTransport sends requests to the application and accepts only answers that carry the nonce of the job.
type checkedTransport struct {
	base  http.RoundTripper
	nonce string

	mu   sync.Mutex
	seen map[string]bool
	cov  coverage
}

func newCheckedTransport(nonce string) *checkedTransport {
	return &checkedTransport{nonce: nonce, seen: map[string]bool{}, cov: coverage{URLs: []string{}}, base: &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConnsPerHost:   8,
		DisableCompression:    true,
	}}
}

func (t *checkedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cov.Requests++
	if err != nil {
		t.cov.TransportErrors++
		return nil, err
	}
	if resp.Header.Get(nonceHeader) != t.nonce {
		t.cov.NonceErrors++
		_ = resp.Body.Close()
		return nil, errNonce
	}
	if resp.Header.Get(relayErrorHeader) != "" {
		t.cov.TransportErrors++
	} else {
		t.record(r, resp.StatusCode)
	}
	resp.Header.Del(nonceHeader)
	resp.Header.Del(relayErrorHeader)
	if resp.ContentLength > maxResponseBody || resp.ContentLength < 0 {
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
	}
	resp.Body = &limitedBody{Reader: io.LimitReader(resp.Body, maxResponseBody), Closer: resp.Body}
	return resp, nil
}

type limitedBody struct {
	io.Reader
	io.Closer
}

func (t *checkedTransport) record(r *http.Request, status int) {
	t.cov.Answers++
	if status < http.StatusBadRequest {
		t.cov.UsefulAnswers++
	}
	key := cleanText(r.Method+" "+r.URL.EscapedPath(), maxURLRunes)
	if status != http.StatusNotFound && len(t.cov.URLs) < maxCoverageURLs && !t.seen[key] {
		t.seen[key] = true
		t.cov.URLs = append(t.cov.URLs, key)
	}
}

func (t *checkedTransport) coverage() coverage {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.cov
	out.URLs = append([]string{}, t.cov.URLs...)
	return out
}

func (t *checkedTransport) block() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cov.Blocked++
}

// scanRelay is the only way out of ZAP: a loopback proxy that reaches the application and nothing else. Without it a
// hostile application could send ZAP, with a link or a redirect, to the services of verifier-net.
type scanRelay struct {
	transport *checkedTransport
	listener  net.Listener
	server    *http.Server
}

func startRelay(app *url.URL, nonce string) (*scanRelay, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	t := newCheckedTransport(nonce)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host = app.Scheme, app.Host
			r.Out.Host = app.Host
		},
		Transport:    t,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) },
		ErrorLog:     log.New(io.Discard, "", 0), // the texts come from the application
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect || r.URL.Scheme != app.Scheme || r.URL.Host != app.Host {
			t.block()
			http.Error(w, "blocked", http.StatusForbidden)
			return
		}
		proxy.ServeHTTP(w, r)
	})
	s := &scanRelay{transport: t, listener: listener, server: &http.Server{
		Handler: handler, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0),
	}}
	go func() { _ = s.server.Serve(listener) }()
	return s, nil
}

func (s *scanRelay) port() string { return strconv.Itoa(s.listener.Addr().(*net.TCPAddr).Port) }

func (s *scanRelay) close() { _ = s.server.Close() }
