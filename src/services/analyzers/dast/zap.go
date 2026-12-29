package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	maxReportBytes = 8 << 20
	maxLogBytes    = 16 << 20
	planDone       = "Automation plan succeeded!"
)

var versionRe = regexp.MustCompile(`(?m)^(\d+\.\d+\.\d+)\s*$`)

// scanTask is what one scan needs to know about the application.
type scanTask struct {
	app     *url.URL
	routes  []string
	openAPI []byte // nil without a document
	relay   string // port of the loopback relay
}

// scanResult is the outcome of a scan. Any problem makes the verdict ERROR.
type scanResult struct {
	raw      json.RawMessage
	alerts   []alert
	problems []string
}

type scanner interface {
	scan(ctx context.Context, jobID string, task scanTask) scanResult
}

// zapScanner runs ZAP with the Automation Framework: one process and one home directory per job, no daemon.
type zapScanner struct {
	run      commandRunner
	self     string // this binary, which confines itself before executing the JVM
	java     string
	jar      string
	workRoot string
	confined bool
	timeout  time.Duration
}

// activeRules is the active scan policy: release rules with High impact on a Python application. Every other active
// rule is off.
var activeRules = []int{
	6,     // path traversal
	20019, // external redirect
	40012, // reflected XSS
	40014, // persistent XSS, with 40016 and 40017 that prepare it
	40016,
	40017,
	40018, // SQL injection
	90019, // server side code injection
	90020, // OS command injection
	90023, // XXE
	90035, // server side template injection
	90036, // blind server side template injection
	90037, // time based OS command injection
}

type object = map[string]any

// buildPlan writes the automation plan. JSON is valid YAML, so that no text of the repository can alter its structure.
func buildPlan(task scanTask, home string) ([]byte, error) {
	root := task.app.String() + "/"
	requests := []object{{"url": root, "method": "GET"}}
	for _, route := range task.routes {
		if route != "/" && route != openAPIPath {
			requests = append(requests, object{"url": task.app.String() + route, "method": "GET"})
		}
	}
	rules := make([]object, 0, len(activeRules))
	for _, id := range activeRules {
		rules = append(rules, object{"id": id, "strength": "Medium", "threshold": "Medium"})
	}
	jobs := []object{{"type": "passiveScan-config", "parameters": object{
		"maxAlertsPerRule": 20, "scanOnlyInScope": true, "maxBodySizeInBytesToScan": maxResponseBody,
	}}}
	if task.openAPI != nil {
		jobs = append(jobs, object{"type": "openapi", "parameters": object{
			"apiFile": filepath.Join(home, "openapi.json"), "targetUrl": task.app.String(), "context": "target",
		}})
	}
	wait := object{"type": "passiveScan-wait", "parameters": object{"maxDuration": 0}}
	jobs = append(jobs,
		object{"type": "requestor", "requests": requests},
		// Depth and children are bounded, time is not: a scan cut by ZAP itself would look complete.
		object{"type": "spider", "parameters": object{
			"context": "target", "maxDuration": 0, "maxDepth": 5, "maxChildren": 50, "threadCount": 4,
			"parseRobotsTxt": true, "parseSitemapXml": true,
		}},
		wait,
		object{
			"type": "activeScan",
			"parameters": object{
				"context": "target", "maxRuleDurationInMins": 0, "maxScanDurationInMins": 0, "threadPerHost": 4,
				"maxAlertsPerRule": 20, "handleAntiCSRFTokens": true,
			},
			"policyDefinition": object{"defaultStrength": "Medium", "defaultThreshold": "Off", "rules": rules},
		},
		wait,
		object{"type": "report", "parameters": object{
			"template": "traditional-json", "reportDir": home, "reportFile": "report.json",
		}},
	)
	return json.Marshal(object{
		"env": object{
			"contexts": []object{{
				"name": "target", "urls": []string{root},
				"includePaths": []string{regexp.QuoteMeta(root) + ".*"},
			}},
			"parameters": object{"failOnError": true, "failOnWarning": false, "progressToStdout": true},
		},
		"jobs": jobs,
	})
}

// zapArgs are the options of ZAP. No update check, no add-on download, no telemetry; the local proxy that ZAP opens
// even with -cmd and the callback service stay on loopback, and the API needs a random key nobody receives.
func zapArgs(home, relayPort, apiKey string) []string {
	args := []string{"-cmd", "-silent", "-dir", filepath.Join(home, "zap"), "-autorun", filepath.Join(home, "plan.yaml")}
	for _, option := range []string{
		"start.checkForUpdates=false", "start.checkAddonUpdates=false", "start.installAddonUpdates=false",
		"start.installScannerRules=false", "start.downloadNewRelease=false", "start.reportReleaseAddons=false",
		"start.reportBetaAddons=false", "start.reportAlphaAddons=false", "callhome.tel.enabled=false",
		"api.enabled=false", "api.uienabled=false", "api.disablekey=false", "api.key=" + apiKey,
		"oast.callback.localaddr=127.0.0.1",
		"network.connection.httpProxy.enabled=true", "network.connection.httpProxy.host=127.0.0.1",
		"network.connection.httpProxy.port=" + relayPort,
	} {
		args = append(args, "-config", option)
	}
	return args
}

func (z *zapScanner) environment(home string) []string {
	return []string{"PATH=/usr/bin:/bin", "HOME=" + home, "LANG=C.UTF-8"}
}

func (z *zapScanner) jvmArgs(home string) []string {
	return []string{"-Xmx1g", "-XX:-UsePerfData", "-Djava.io.tmpdir=" + filepath.Join(home, "tmp"), "-jar", z.jar}
}

// version asks ZAP for its version.
func (z *zapScanner) version(ctx context.Context) (string, error) {
	home, err := z.newHome()
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(home) }()
	args := append(z.jvmArgs(home), "-cmd", "-silent", "-dir", filepath.Join(home, "zap"), "-version")
	out, code, err := z.run(ctx, home, z.environment(home), z.java, args...)
	if err != nil || code != 0 {
		return "", fmt.Errorf("zap -version failed (exit %d): %w", code, err)
	}
	m := versionRe.FindSubmatch(out)
	if m == nil {
		return "", errors.New("zap -version: no version found")
	}
	return "zap-" + string(m[1]), nil
}

func (z *zapScanner) newHome() (string, error) {
	home, err := os.MkdirTemp(z.workRoot, "zap-*")
	if err != nil {
		return "", err
	}
	return home, os.Mkdir(filepath.Join(home, "tmp"), 0o700)
}

func (z *zapScanner) scan(ctx context.Context, jobID string, task scanTask) scanResult {
	home, err := z.newHome()
	if err != nil {
		log.Printf("[%s] job=%s zap home: %v", serviceName, jobID, err)
		return scanResult{problems: []string{"ZAP non avviato."}}
	}
	defer func() {
		if err := os.RemoveAll(home); err != nil {
			log.Printf("[%s] job=%s cleanup: %v", serviceName, jobID, err)
		}
	}()
	if err := z.prepare(home, task); err != nil {
		log.Printf("[%s] job=%s zap plan: %v", serviceName, jobID, err)
		return scanResult{problems: []string{"Piano di scansione non preparato."}}
	}
	ctx, cancel := context.WithTimeout(ctx, z.timeout)
	defer cancel()
	name, args := z.java, append(z.jvmArgs(home), zapArgs(home, task.relay, rand.Text())...)
	if z.confined {
		name, args = z.self, append([]string{confinedCommand, home, task.relay, z.java}, args...)
	}
	out, code, err := z.run(ctx, home, z.environment(home), name, args...)
	switch {
	case ctx.Err() != nil:
		return scanResult{problems: []string{"Scansione ZAP non completata nel tempo previsto."}}
	case err != nil || code != 0 || !bytes.Contains(out, []byte(planDone)):
		log.Printf("[%s] job=%s zap exit=%d err=%v last output: %q", serviceName, jobID, code, err, lastBytes(out, 600))
		return scanResult{problems: []string{fmt.Sprintf("ZAP non ha completato il piano di scansione (codice %d).", code)}}
	}
	return z.collect(home, jobID)
}

func (z *zapScanner) prepare(home string, task scanTask) error {
	plan, err := buildPlan(task, home)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(home, "plan.yaml"), plan, 0o600); err != nil {
		return err
	}
	if task.openAPI == nil {
		return nil
	}
	return os.WriteFile(filepath.Join(home, "openapi.json"), task.openAPI, 0o600)
}

// collect reads the report and refuses a scan in which ZAP logged an internal error, for example in a rule.
func (z *zapScanner) collect(home, jobID string) scanResult {
	raw, err := readLimited(filepath.Join(home, "report.json"), maxReportBytes)
	if err != nil {
		log.Printf("[%s] job=%s zap report: %v", serviceName, jobID, err)
		return scanResult{problems: []string{"Report di ZAP mancante o troppo grande."}}
	}
	alerts, err := parseReport(raw)
	if err != nil {
		log.Printf("[%s] job=%s zap report: %v", serviceName, jobID, err)
		return scanResult{problems: []string{"Report di ZAP non valido."}}
	}
	res := scanResult{raw: raw, alerts: alerts}
	first, err := firstLogError(filepath.Join(home, "zap", "zap.log"))
	if err != nil || first != "" {
		log.Printf("[%s] job=%s zap log: %q %v", serviceName, jobID, first, err)
		res.problems = append(res.problems, "ZAP ha segnalato un errore interno durante la scansione.")
	}
	return res
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- fixed name below the home of this scan
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(raw)) > limit {
		err = errors.New("file too large")
	}
	return raw, err
}

func firstLogError(path string) (string, error) {
	raw, err := readLimited(path, maxLogBytes)
	if err != nil {
		return "", err
	}
	lines := bufio.NewScanner(bytes.NewReader(raw))
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		if line := lines.Text(); logErrorRe.MatchString(line) && !noInterfacesRe.MatchString(line) {
			return cleanText(line, maxTextRunes), nil
		}
	}
	return "", lines.Err()
}

// logErrorRe matches the level column of zap.log ("<date> [<thread>] ERROR <class> - ...").
var logErrorRe = regexp.MustCompile(`^\d{4}-\d\d-\d\d [\d:,]+ \[[^\]]*\] (ERROR|FATAL) `)

// noInterfacesRe matches the one error caused by the confinement: at startup ZAP lists the network interfaces, for which
// the JVM needs a UDP socket (denied by seccomp.go), only to suggest an address for the callback service.
var noInterfacesRe = regexp.MustCompile(`^[^\]]*\] ERROR NetworkUtils - No network interfaces configured$`)

func lastBytes(b []byte, n int) string {
	return strings.TrimSpace(string(b[max(0, len(b)-n):]))
}
