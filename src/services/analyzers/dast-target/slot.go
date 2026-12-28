package main

import (
	"crypto/rand"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

var (
	errSandboxBusy        = errors.New("sandbox already used by a job")
	errSandboxOwnerDenied = errors.New("sandbox owned by a different job")
	errSandboxState       = errors.New("operation not allowed in this state")
)

const (
	statusIdle     = "idle"     // new container, no job yet
	statusLoading  = "loading"  // receiving the snapshot
	statusLoaded   = "loaded"   // snapshot verified
	statusStarting = "starting" // application starting
	statusRunning  = "running"  // application answering
	statusExited   = "exited"   // application ended or never started
	statusDraining = "draining" // the container is about to exit

	// minUptime keeps Docker from applying its restart back-off, which doubles for containers living less than 10 s.
	minUptime = 10500 * time.Millisecond
	// maxJobTime ends a job whose dast-analyzer disappeared.
	maxJobTime = 300 * time.Second
	// exitDelay lets the answer to stop reach the caller.
	exitDelay = 200 * time.Millisecond
)

// sandbox serves exactly one job (sandboxSlot): it never goes back to idle, only a new container does.
type sandbox struct {
	workRoot string
	bootID   string
	bootTime time.Time
	appAddr  string // loopback address of the application
	limits   limits
	python   pythonCommands
	startMax time.Duration
	minUp    time.Duration
	exit     func(code int)
	killAll  func()

	mu     sync.Mutex
	status string
	jobID  string
	digest string
	nonce  string
	app    *appProcess
	// connectErrors counts the requests that found nothing listening behind the relay.
	connectErrors int
}

func newSandbox(workRoot string) (*sandbox, error) {
	s := &sandbox{
		workRoot: filepath.Join(workRoot, "job"),
		bootID:   rand.Text(),
		bootTime: time.Now(),
		appAddr:  "127.0.0.1:8001",
		limits:   defaultLimits,
		python:   defaultPython,
		startMax: 45 * time.Second,
		minUp:    minUptime,
		exit:     os.Exit,
		status:   statusIdle,
	}
	s.killAll = s.killProcesses
	// A leftover here would mean that the container was not recreated: refuse to run.
	if err := os.Mkdir(s.workRoot, 0o700); err != nil {
		return nil, err
	}
	return s, nil
}

// acquire gives the sandbox to jobID, once.
func (s *sandbox) acquire(jobID, digest string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status != statusIdle {
		return errSandboxBusy
	}
	s.status, s.jobID, s.digest = statusLoading, jobID, digest
	time.AfterFunc(maxJobTime, func() {
		log.Printf("[%s] job=%s watchdog expired", serviceName, jobID) // #nosec G706 -- jobID matches jobIDRe
		s.drain()
	})
	return nil
}

// advance moves the job from one state to the next one.
func (s *sandbox) advance(jobID, from, to string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.jobID != jobID:
		return errSandboxOwnerDenied
	case s.status != from:
		return errSandboxState
	}
	s.status = to
	return nil
}

func (s *sandbox) owns(jobID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jobID == jobID
}

// currentStatus reports an application that ended on its own as exited.
func (s *sandbox) currentStatus() (status, jobID string, connectErrors int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status == statusRunning && s.app.ended() {
		s.status = statusExited
	}
	return s.status, s.jobID, s.connectErrors
}

// drain kills every process of the job and then ends the container. When PID 1 exits, the kernel kills whatever
// is left in its PID namespace, sessions detached with setsid included.
func (s *sandbox) drain() {
	s.mu.Lock()
	if s.status == statusDraining {
		s.mu.Unlock()
		return
	}
	s.status = statusDraining
	s.mu.Unlock()
	s.killAll()
	go func() {
		time.Sleep(max(exitDelay, s.minUp-time.Since(s.bootTime)))
		s.exit(0)
	}()
}

func (s *sandbox) killProcesses() {
	if os.Getpid() == 1 {
		_ = syscall.Kill(-1, syscall.SIGKILL) // every process of the container except this one
		return
	}
	s.mu.Lock()
	app := s.app
	s.mu.Unlock()
	if app != nil {
		app.kill()
	}
}
