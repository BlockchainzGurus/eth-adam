package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

var (
	errJobNotFound  = errors.New("job not found")
	errJobForbidden = errors.New("job owned by another user")
	errJobConflict  = errors.New("job state conflict")
	errOracleBusy   = errors.New("oracle unavailable")
	errOracle       = errors.New("oracle request failed")
)

const maxOracleBytes = 4 << 20

// createJobRequest is CreateJobRequest of openapi-internal.yaml.
type createJobRequest struct {
	JobID                 string     `json:"jobId"`
	UserID                string     `json:"userId"`
	CanonicalRepoURL      string     `json:"canonicalRepoUrl"`
	Owner                 string     `json:"owner"`
	Repo                  string     `json:"repo"`
	CommitSHA             string     `json:"commitSha"`
	CommitMessage         string     `json:"commitMessage,omitempty"`
	CommittedAt           *time.Time `json:"committedAt,omitempty"`
	ConfirmationExpiresAt time.Time  `json:"confirmationExpiresAt"`
}

// updateJobRequest is UpdateJobRequest of openapi-internal.yaml. oracle writes details.confirmedAt by itself.
type updateJobRequest struct {
	State              schema.JobState `json:"state,omitempty"`
	SourceDigestSHA256 string          `json:"sourceDigestSha256,omitempty"`
	RejectionReason    string          `json:"rejectionReason,omitempty"`
	Details            map[string]any  `json:"details,omitempty"`
}

// oracleClient calls the job routes of oracle, the only service that reaches certificate-db.
type oracleClient struct {
	base string
	http *http.Client
}

type requestIDKey struct{}

// call sends a JSON request, or the bytes of an encoded one, and decodes the answer, which must have status want.
func (o *oracleClient) call(ctx context.Context, method, path string, in any, want int, out any) error {
	body, encoded := in.([]byte)
	if in != nil && !encoded {
		var err error
		if body, err = encodeJSON(in); err != nil {
			return err
		}
	}
	//nolint:gosec // G704: base is operator-configured, and the job id in path matched jobIDRe.
	req, err := http.NewRequestWithContext(ctx, method, o.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if id, ok := ctx.Value(requestIDKey{}).(string); ok {
		req.Header.Set("X-Request-ID", id)
	}
	//nolint:gosec // G704: as above.
	resp, err := o.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", errOracle, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		return oracleStatusError(resp)
	}
	if err := json.NewDecoder(&capReader{r: resp.Body, left: maxOracleBytes}).Decode(out); err != nil {
		return fmt.Errorf("%w: response: %w", errOracle, err)
	}
	return nil
}

func oracleStatusError(resp *http.Response) error {
	switch code := resp.StatusCode; code {
	case http.StatusForbidden:
		return errJobForbidden
	case http.StatusNotFound:
		return errJobNotFound
	case http.StatusConflict:
		return errJobConflict
	case http.StatusServiceUnavailable:
		return &busyError{after: retryAfter(resp.Header), err: errOracleBusy}
	default:
		return fmt.Errorf("%w: status %d", errOracle, code)
	}
}

func (o *oracleClient) createJob(ctx context.Context, req createJobRequest) error {
	var job schema.AnalysisJob
	if err := o.call(ctx, http.MethodPost, "/v1/jobs", req, http.StatusCreated, &job); err != nil {
		return err
	}
	if job.JobID != req.JobID || job.CommitSHA != req.CommitSHA || job.State != schema.StateAwaitingConfirmation {
		return fmt.Errorf("%w: created job does not match the request", errOracle)
	}
	return nil
}

// getJob reads a JobDetail. The ownership check is done by oracle, which receives userID: JobDetail does not
// carry the owner. If oracle does return one, it must match.
func (o *oracleClient) getJob(ctx context.Context, jobID, userID string) (schema.AnalysisJob, error) {
	var job schema.AnalysisJob
	path := "/v1/jobs/" + url.PathEscape(jobID) + "?userId=" + url.QueryEscape(userID)
	if err := o.call(ctx, http.MethodGet, path, nil, http.StatusOK, &job); err != nil {
		return job, err
	}
	canonical, owner, repo, err := validate.CanonicalizeGitHubRepoURL(job.CanonicalRepoURL)
	switch {
	case job.UserID != "" && job.UserID != userID:
		return job, errJobForbidden
	case job.JobID != jobID, err != nil, canonical != job.CanonicalRepoURL, owner != job.Owner, repo != job.Repo,
		validate.CommitSHA(job.CommitSHA) != nil:
		return job, fmt.Errorf("%w: inconsistent job", errOracle)
	}
	return job, nil
}

func (o *oracleClient) updateJob(ctx context.Context, jobID string, req updateJobRequest) error {
	var job schema.AnalysisJob
	if err := o.call(ctx, http.MethodPatch, "/v1/jobs/"+url.PathEscape(jobID), req, http.StatusOK, &job); err != nil {
		return err
	}
	if job.JobID != jobID || job.State != req.State {
		return fmt.Errorf("%w: updated job does not match the request", errOracle)
	}
	return nil
}
