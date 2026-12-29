package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	syncInterval    = 10 * time.Minute
	syncRetry       = 30 * time.Second // while an analyzer or oracle does not answer
	healthTimeout   = 5 * time.Second
	maxHealthBytes  = 8 << 10
	maxEngineLength = 128 // limit of oracle
)

// analyzerVersion is an element of the sync request.
type analyzerVersion struct {
	Kind          schema.AnalyzerKind `json:"kind"`
	EngineVersion string              `json:"engineVersion"`
	RulesetHash   string              `json:"rulesetHash"`
}

type syncResponse struct {
	Updated              int `json:"updated"`
	NotificationsCreated int `json:"notificationsCreated"`
}

// startSync keeps oracle informed about the versions of the analyzers, so that it can mark the certificates to be
// verified again. It never delays or blocks a job.
func (v *verifier) startSync() {
	v.wg.Go(func() {
		last := ""
		for {
			wait := syncInterval
			problem := ""
			if err := v.syncVersions(v.base); err != nil {
				wait, problem = syncRetry, err.Error()
			}
			if problem != last && problem != "" && v.base.Err() == nil { // not the same line every 30 s
				//nolint:gosec // G706: %q escapes line breaks, and the text comes from errors of internal services.
				log.Printf("[verifier] version sync: %q", problem)
			}
			last = problem
			select {
			case <-v.base.Done():
				return
			case <-time.After(wait):
			}
		}
	})
}

// syncVersions sends the versions read from /healthz. The ones available are sent even if a service does not answer.
func (v *verifier) syncVersions(ctx context.Context) error {
	var versions []analyzerVersion
	var problems []string
	c := v.analyzers
	for _, svc := range []analyzerService{c.sbom, c.sast, c.dast, c.ai} {
		version, err := c.version(ctx, svc)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: %v", svc.kind, err))
		case version.EngineVersion != "": // llm-analyzer omits it until its model has answered once
			versions = append(versions, version)
		}
	}
	if len(versions) > 0 {
		callCtx, cancel := context.WithTimeout(ctx, v.requestTimeout)
		defer cancel()
		var resp syncResponse
		err := v.oracle.call(callCtx, http.MethodPost, "/v1/oracle/analyzers/sync",
			map[string]any{"analyzers": versions}, http.StatusOK, &resp)
		switch {
		case err != nil:
			problems = append(problems, err.Error())
		case resp.Updated > 0:
			log.Printf("[verifier] version sync: %d updated, %d notifications", resp.Updated, resp.NotificationsCreated)
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("incomplete: %s", strings.Join(problems, "; "))
	}
	return nil
}

func (c *analyzerClient) version(parent context.Context, svc analyzerService) (analyzerVersion, error) {
	ctx, cancel := context.WithTimeout(parent, healthTimeout)
	defer cancel()
	out := analyzerVersion{Kind: svc.kind}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, svc.base+"/healthz", nil)
	if err != nil {
		return out, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return out, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("status %d", resp.StatusCode)
	}
	var health struct {
		EngineVersion string `json:"engineVersion"`
		RulesetHash   string `json:"rulesetHash"`
	}
	if err := json.NewDecoder(&capReader{r: resp.Body, left: maxHealthBytes}).Decode(&health); err != nil {
		return out, err
	}
	// oracle refuses the whole request for one invalid element.
	if validate.SHA256Hex(health.RulesetHash) != nil || len(health.EngineVersion) > maxEngineLength ||
		validate.SafeString(health.EngineVersion) != nil {
		return out, fmt.Errorf("invalid version in /healthz")
	}
	out.EngineVersion, out.RulesetHash = health.EngineVersion, health.RulesetHash
	return out, nil
}
