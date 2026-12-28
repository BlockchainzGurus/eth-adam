package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	openAPIPath     = "/openapi.json"
	maxOpenAPIBytes = 2 << 20
)

var errExternalRef = errors.New("il documento OpenAPI contiene riferimenti esterni")

// fetchOpenAPI returns the OpenAPI 3 document of the application made safe for ZAP, or nil when there is none.
// ZAP never downloads it: its parser would resolve external references (other hosts, local files).
func fetchOpenAPI(ctx context.Context, app *url.URL, nonce string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, app.String()+openAPIPath, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport:     newCheckedTransport(nonce),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("richiesta di " + openAPIPath + " non riuscita")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxOpenAPIBytes+1))
	if err != nil {
		return nil, errors.New("lettura di " + openAPIPath + " non riuscita")
	}
	if len(raw) > maxOpenAPIBytes {
		return nil, errors.New("documento OpenAPI troppo grande")
	}
	return sanitiseOpenAPI(raw, app)
}

func sanitiseOpenAPI(raw []byte, app *url.URL) ([]byte, error) {
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	_ = dec.Decode(&doc) // on failure there is no version below: an ordinary page at that path
	if version, ok := doc["openapi"].(string); !ok || !strings.HasPrefix(version, "3.") {
		return nil, nil
	}
	if hasExternalRef(doc) {
		return nil, errExternalRef
	}
	dropServers(doc)
	doc["servers"] = []any{map[string]any{"url": app.String()}}
	return json.Marshal(doc)
}

// dropServers removes the servers of paths and operations: they would send ZAP to a host that the relay blocks, and
// those operations would silently stay out of the scan.
func dropServers(doc map[string]any) {
	paths, _ := doc["paths"].(map[string]any)
	for _, item := range paths {
		operations, _ := item.(map[string]any)
		delete(operations, "servers")
		for _, operation := range operations {
			if fields, ok := operation.(map[string]any); ok {
				delete(fields, "servers")
			}
		}
	}
}

func hasExternalRef(v any) bool {
	switch typed := v.(type) {
	case map[string]any:
		for key, value := range typed {
			if ref, ok := value.(string); ok && key == "$ref" && !strings.HasPrefix(ref, "#") {
				return true
			}
			if hasExternalRef(value) {
				return true
			}
		}
	case []any:
		for _, value := range typed {
			if hasExternalRef(value) {
				return true
			}
		}
	}
	return false
}
