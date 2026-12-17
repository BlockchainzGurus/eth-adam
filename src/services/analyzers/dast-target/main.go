package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/validate"
)

type sandboxStartRequest struct {
	JobID        string `json:"jobId"`
	SnapshotPath string `json:"snapshotPath"`
	Entrypoint   string `json:"entrypoint,omitempty"`
	Port         int    `json:"port,omitempty"`
}

type sandboxStopRequest struct {
	JobID string `json:"jobId"`
}

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8081")
	mux := http.NewServeMux()

	mux.HandleFunc("POST /v1/sandbox/start", func(w http.ResponseWriter, r *http.Request) {
		var req sandboxStartRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
			return
		}
		if err := validate.SafeString(req.JobID); err != nil || req.JobID == "" {
			apierr.WritePublic(w, http.StatusBadRequest, "UNSAFE_INPUT", "jobId non valido.", err)
			return
		}
		if err := validate.SafeString(req.SnapshotPath); err != nil || !strings.HasPrefix(req.SnapshotPath, "/work/shared-snapshots/") {
			apierr.WritePublic(w, http.StatusBadRequest, "UNSAFE_INPUT", "snapshotPath non valido.", err)
			return
		}
		// TODO: avviare in isolamento non-root la webapp Python (Flask/FastAPI/ASGI) su :8000
		// dallo snapshot RO senza accesso a Internet su dast-sandbox-net.
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "DAST target sandbox in fase di completamento.", nil)
	})

	mux.HandleFunc("POST /v1/sandbox/stop", func(w http.ResponseWriter, r *http.Request) {
		var req sandboxStopRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
			return
		}
		if err := validate.SafeString(req.JobID); err != nil || req.JobID == "" {
			apierr.WritePublic(w, http.StatusBadRequest, "UNSAFE_INPUT", "jobId non valido.", err)
			return
		}
		// TODO: terminare il processo applicativo target e pulire la directory temporanea /tmp tra un job e l'altro.
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "DAST target sandbox stop in fase di completamento.", nil)
	})

	if err := mtls.ServeService("dast-target", addr, false, mux); err != nil {
		log.Fatalf("dast-target exited: %v", err)
	}
}
