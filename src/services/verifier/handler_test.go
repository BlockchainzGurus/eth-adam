package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"eth-adam/services/pkg/schema"
)

func TestResolveCreatesJob(t *testing.T) {
	for name, sha := range map[string]string{"pinned": testSHA, "default branch": ""} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, sampleFiles)
			body := resolveBody(sha)
			if sha == "" {
				body = strings.Replace(body, `"commitSha":"",`, "", 1)
			}
			rec := e.post("/v1/jobs/resolve", body)
			if rec.Code != 200 {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			var got, sent map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &got)
			reqs := e.oracle.all()
			if len(reqs) != 1 || reqs[0].method != "POST" || reqs[0].uri != "/v1/jobs" || reqs[0].requestID != otherUser {
				t.Fatalf("oracle requests: %+v", reqs)
			}
			_ = json.Unmarshal([]byte(reqs[0].body), &sent)
			assertKeys(t, got, "jobId", "canonicalRepoUrl", "owner", "repo", "commitSha", "commitMessage", "committedAt", "confirmationExpiresAt", "state")
			assertKeys(t, sent, "jobId", "userId", "canonicalRepoUrl", "owner", "repo", "commitSha", "commitMessage", "committedAt", "confirmationExpiresAt")
			for key, want := range map[string]string{"canonicalRepoUrl": "https://github.com/Owner/Repo", "commitSha": testSHA,
				"commitMessage": "Fix bug\n\n<img src=x>", "committedAt": "2026-12-20T10:00:00Z"} {
				if got[key] != want || sent[key] != want {
					t.Errorf("%s: response %v, oracle %v", key, got[key], sent[key])
				}
			}
			if id, _ := got["jobId"].(string); !jobIDRe.MatchString(id) || sent["jobId"] != id || got["state"] != "AWAITING_CONFIRMATION" {
				t.Errorf("response %v", got)
			}
			compared := false
			for _, r := range e.gh.all() {
				compared = compared || strings.Contains(r.uri, "/compare/release%2Fmain..."+testSHA)
				if r.auth != "Bearer "+testToken {
					t.Errorf("missing token on %s", r.uri)
				}
			}
			if compared != (sha != "") {
				t.Errorf("compare called: %v", compared)
			}
			assertNoToken(t, e, rec.Body.String())
		})
	}
}

func assertKeys(t *testing.T, m map[string]any, keys ...string) {
	t.Helper()
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			t.Errorf("missing %q", k)
		}
	}
	if len(m) != len(keys) {
		t.Errorf("fields outside the contract: %v", m)
	}
}

func TestBadRequests(t *testing.T) {
	resolve, confirm, cancel := "/v1/jobs/resolve", "/v1/jobs/"+testJob+"/confirm", "/v1/jobs/"+testJob+"/cancel"
	cases := map[string]struct{ path, body, code string }{
		"empty":           {resolve, ``, "INVALID_JSON"},
		"unknown field":   {resolve, `{"userId":"` + testUser + `","x":1}`, "INVALID_JSON"},
		"trailing data":   {cancel, `{"userId":"` + testUser + `"} {}`, "INVALID_JSON"},
		"duplicate field": {cancel, `{"userId":"` + testUser + `","userId":"` + otherUser + `"}`, "INVALID_JSON"},
		"too large":       {resolve, `{"userId":"` + strings.Repeat("a", maxBodyBytes) + `"}`, "BAD_REQUEST"},
		"user":            {cancel, `{"userId":"admin"}`, "BAD_REQUEST"},
		"missing user":    {resolve, `{"repoUrl":"https://github.com/a/b"}`, "BAD_REQUEST"},
		"url":             {resolve, `{"userId":"` + testUser + `","repoUrl":"https://gitlab.com/a/b"}`, "INVALID_REPO_URL"},
		"branch":          {resolve, `{"userId":"` + testUser + `","repoUrl":"https://github.com/a/b","commitSha":"main"}`, "INVALID_COMMIT_SHA"},
		"missing sha":     {confirm, `{"userId":"` + testUser + `"}`, "INVALID_COMMIT_SHA"},
		"token header":    {confirm, strings.Replace(confirmBody(), testToken, `a\r\nX: y`, 1), "UNSAFE_INPUT"},
		"entrypoint":      {confirm, strings.Replace(confirmBody(), "app.py", `a\u0000b`, 1), "UNSAFE_INPUT"},
		"job id":          {"/v1/jobs/a.b.c.d.e.f/confirm", confirmBody(), "BAD_REQUEST"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, sampleFiles)
			rec := e.post(tc.path, tc.body)
			assertError(t, rec.Code, rec.Body.String(), 400, tc.code)
			if len(e.oracle.all())+len(e.gh.all()) != 0 {
				t.Error("request forwarded")
			}
		})
	}
}

func TestConfirmRefusals(t *testing.T) {
	path := "/v1/jobs/" + testJob + "/confirm"
	past := time.Now().Add(-time.Second)
	cases := map[string]struct {
		prepare func(*env)
		body    string
		status  int
		code    string
	}{
		"expired":        {func(e *env) { e.oracle.job.ConfirmationExpiresAt = &past }, confirmBody(), 409, "JOB_STATE_CONFLICT"},
		"no expiry":      {func(e *env) { e.oracle.job.ConfirmationExpiresAt = nil }, confirmBody(), 409, "JOB_STATE_CONFLICT"},
		"wrong state":    {func(e *env) { e.oracle.job.State = schema.StateRejected }, confirmBody(), 409, "JOB_STATE_CONFLICT"},
		"other commit":   {func(*env) {}, strings.Replace(confirmBody(), testSHA, strings.Repeat("a", 40), 1), 409, "CONFLICT"},
		"other user":     {func(*env) {}, strings.Replace(confirmBody(), testUser, otherUser, 1), 403, "FORBIDDEN"},
		"unknown job":    {func(e *env) { e.oracle.job.JobID = "job-other" }, confirmBody(), 404, "NOT_FOUND"},
		"bad job repo":   {func(e *env) { e.oracle.job.Owner = "../x" }, confirmBody(), 502, "UPSTREAM_ERROR"},
		"patch conflict": {func(e *env) { e.oracle.fail["PATCH"] = 409 }, confirmBody(), 409, "JOB_STATE_CONFLICT"},
		"oracle stub":    {func(e *env) { e.oracle.fail["GET"] = 501 }, confirmBody(), 502, "UPSTREAM_ERROR"},
		"oracle busy":    {func(e *env) { e.oracle.fail["GET"] = 503 }, confirmBody(), 503, "SERVICE_UNAVAILABLE"},
		"already active": {func(e *env) { e.v.active[testJob] = true }, confirmBody(), 409, "JOB_STATE_CONFLICT"},
		"no slot":        {func(e *env) { e.v.slots <- struct{}{}; e.v.slots <- struct{}{} }, confirmBody(), 503, "SERVICE_UNAVAILABLE"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, sampleFiles)
			tc.prepare(e)
			before := len(e.v.slots)
			rec := e.post(path, tc.body)
			assertError(t, rec.Code, rec.Body.String(), tc.status, tc.code)
			if _, states := e.oracle.snapshot(); len(states) != 0 {
				t.Errorf("state changed: %v", states)
			}
			if len(e.gh.all()) != 0 || len(e.v.slots) != before {
				t.Error("work started or slot leaked")
			}
			assertNoToken(t, e, rec.Body.String())
		})
	}
}

func TestResolveOracleFailures(t *testing.T) {
	for code, want := range map[int]int{501: 502, 403: 502, 404: 502, 409: 502, 503: 503} {
		e := newEnv(t, sampleFiles)
		e.oracle.fail["POST"] = code
		if rec := e.post("/v1/jobs/resolve", resolveBody(testSHA)); rec.Code != want {
			t.Errorf("oracle %d: got %d, want %d", code, rec.Code, want)
		}
	}
}

func TestCancel(t *testing.T) {
	e := newEnv(t, sampleFiles)
	body := `{"userId":"` + testUser + `"}`
	rec := e.post("/v1/jobs/"+testJob+"/cancel", body)
	var got map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != 200 || got["state"] != "REJECTED" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	assertKeys(t, got, "jobId", "canonicalRepoUrl", "owner", "repo", "commitSha", "state", "createdAt")
	if job, _ := e.oracle.snapshot(); job.RejectionReason != reasonCancelled {
		t.Errorf("reason %q", job.RejectionReason)
	}
	rec = e.post("/v1/jobs/"+testJob+"/cancel", body)
	assertError(t, rec.Code, rec.Body.String(), 409, "JOB_STATE_CONFLICT")
}

func TestRoutesRequireGatewayCertificate(t *testing.T) {
	e := newEnv(t, sampleFiles)
	e.h = e.v.routes(true)
	rec := e.post("/v1/jobs/resolve", resolveBody(testSHA))
	assertError(t, rec.Code, rec.Body.String(), http.StatusForbidden, "FORBIDDEN")
}
