package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"

	"eth-adam/services/pkg/schema"
)

const (
	backendGemini = "gemini"
	backendLocal  = "local"

	maxModelResponseBytes = 2 << 20
	maxOutputTokens       = 16384
	// maxEngineVersionBytes is MAX_FIELD_LEN of zk-prover.
	maxEngineVersionBytes = 64
)

// modelAnswer is the raw answer of a model and the name of the model that, according to the API, produced it.
type modelAnswer struct {
	model string
	text  string
}

// modelBackend asks a model for one structured answer.
type modelBackend interface {
	kind() string
	configuredModel() string
	ask(ctx context.Context, system, user string) (modelAnswer, error)
}

// Errors of the backends. They carry no part of the request or of the response: they end in the log and in the report.
var (
	errBackendBusy    = errors.New("model rate limited or overloaded")
	errBackendFailed  = errors.New("model request failed")
	errBackendTimeout = errors.New("model timeout")
	errModelRefused   = errors.New("model refused or blocked the request")
	errModelStopped   = errors.New("model answer incomplete")
	errModelAnswer    = errors.New("model answer not valid")
	errModelName      = errors.New("model name missing or not valid in the response")
)

// backends holds the configured backends and the rule on private repositories.
type backends struct {
	gemini, local      modelBackend // nil when not configured
	allowGeminiPrivate bool
}

// choose returns the only backend allowed to see the code, or nil: there is no fallback after a failure either. Private
// code goes to the local model, and to Gemini only with an explicit choice of the operator.
func (b backends) choose(visibility schema.RepoVisibility) modelBackend {
	if visibility == schema.RepoPublic {
		if b.gemini != nil {
			return b.gemini
		}
		return b.local
	}
	if b.local == nil && b.allowGeminiPrivate {
		return b.gemini
	}
	return b.local
}

var modelNameRe = regexp.MustCompile(`^[\x21-\x7e]+$`)

func validModelName(name string) bool {
	return len(name) <= maxEngineVersionBytes && modelNameRe.MatchString(name)
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// newHTTPClient ignores the proxies of the environment and never follows redirects: the code goes only to the
// configured host. The context of each call bounds its duration.
func newHTTPClient(control func(network, address string, c syscall.RawConn) error) *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: control}
	return &http.Client{
		CheckRedirect: noRedirect,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         dialer.DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			IdleConnTimeout:     90 * time.Second,
			ForceAttemptHTTP2:   true,
		},
	}
}

// localHTTPClient connects only to loopback and private addresses, checked after the name resolution: a "local"
// endpoint cannot send the code of a private repository to the Internet by mistake.
func localHTTPClient() *http.Client {
	return newHTTPClient(func(_, address string, _ syscall.RawConn) error {
		addr, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		if ip := addr.Addr().Unmap(); !ip.IsLoopback() && !ip.IsPrivate() {
			return errors.New("local endpoint resolves to a public address")
		}
		return nil
	})
}

func checkBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("base URL must be http(s)://host[:port][/path], without credentials")
	}
	return nil
}

// send runs a request and returns its body. Bodies and URLs never end in the error.
func send(client *http.Client, req *http.Request) ([]byte, error) {
	resp, err := client.Do(req) // #nosec G704 -- constant Gemini host, or the local endpoint set by the operator
	if err != nil {
		if req.Context().Err() != nil {
			return nil, errBackendTimeout
		}
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("%w: %w", errBackendFailed, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	// 429 (quota) and 503 (model overloaded, seen with Gemini on 29/12) are temporary: the caller answers 503 without an
	// attestation and the verifier tries again, instead of a signed ERROR that rejects the job.
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable:
		return nil, errBackendBusy
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%w: status %d", errBackendFailed, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxModelResponseBytes+1))
	switch {
	case req.Context().Err() != nil:
		return nil, errBackendTimeout
	case err != nil:
		return nil, fmt.Errorf("%w: response interrupted", errBackendFailed)
	case len(body) > maxModelResponseBytes:
		return nil, fmt.Errorf("%w: too large", errModelAnswer)
	}
	return body, nil
}

func newAnswer(model, text string) (modelAnswer, error) {
	if !validModelName(model) {
		return modelAnswer{}, errModelName
	}
	if strings.TrimSpace(text) == "" {
		return modelAnswer{}, fmt.Errorf("%w: empty", errModelAnswer)
	}
	return modelAnswer{model: model, text: text}, nil
}
