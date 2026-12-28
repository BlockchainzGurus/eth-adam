// Command dast-target is the disposable sandbox that runs one untrusted Python web application per container life:
// it receives a snapshot, starts the application, relays it on :8000 and exits after the job, so that Docker
// restarts it with new processes and new tmpfs mounts.
package main

import (
	"log"
	"net/http"
	"os"
	"syscall"
	"time"

	"eth-adam/services/pkg/mtls"
)

const serviceName = "dast-target"

// prSetDumpable is PR_SET_DUMPABLE of prctl(2).
const prSetDumpable = 4

// hideProcess makes /proc/<pid>/{mem,environ,fd,...} and ptrace of this process unavailable to the application,
// which runs with the same UID.
func hideProcess() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// routes is the control API, reachable only on dast-sandbox-net.
func (s *sandbox) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sandbox/status", s.handleStatus)
	mux.HandleFunc("PUT /v1/sandbox/{jobId}/snapshot", s.handleSnapshot)
	mux.HandleFunc("POST /v1/sandbox/start", s.handleStart)
	mux.HandleFunc("POST /v1/sandbox/stop", s.handleStop)
	return mux
}

func main() {
	if err := hideProcess(); err != nil {
		log.Fatalf("%s: PR_SET_DUMPABLE: %v", serviceName, err)
	}
	s, err := newSandbox(os.TempDir())
	if err != nil {
		log.Fatalf("%s: %v", serviceName, err)
	}
	relay := &http.Server{
		Addr:              mtls.EnvOrDefault("APP_ADDR", ":8000"),
		Handler:           s.relay(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	go func() { log.Fatalf("%s: relay exited: %v", serviceName, relay.ListenAndServe()) }()
	log.Printf("[%s] bootId=%s", serviceName, s.bootID)
	if err := mtls.ServeService(serviceName, mtls.EnvOrDefault("SERVICE_ADDR", ":8081"), false, s.routes()); err != nil {
		log.Fatalf("%s exited: %v", serviceName, err)
	}
}
