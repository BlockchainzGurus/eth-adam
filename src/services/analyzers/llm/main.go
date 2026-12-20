package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strconv"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
)

func main() {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		log.Fatalf("llm-analyzer: %v", err)
	}
	guardrailURL := mtls.EnvOrDefault("GUARDRAIL_BASE_URL", "http://host.docker.internal:11435/v1")
	guardrailModel := mtls.EnvOrDefault("GUARDRAIL_MODEL", "mistralai/Shieldstral-1.0-3B")

	threshold := 0.50
	if raw := os.Getenv("GUARDRAIL_INJECTION_THRESHOLD"); raw != "" {
		if v, err := strconv.ParseFloat(raw, 64); err == nil {
			threshold = v
		}
	}

	guardrail := NewOpenAIGuardrailClient(guardrailURL, guardrailModel)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/analyze/llm", func(w http.ResponseWriter, r *http.Request) {
		var req schema.LLMAnalysisRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&req); err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
			return
		}
		// TODO: prima dell'assemblaggio, eseguire strip deterministico di commenti/stringhe via Tree-sitter
		// su req.CodeFiles e sugli snippet di req.SASTFindings (AC-INT-CODE-01),
		// includendo il contesto informativo req.VendoredCodeDetected (AC-INT-SBOM-01).
		assembledPayload, err := BuildGuardedPayload(req.CodeFiles, req.SASTFindings)
		if err != nil {
			apierr.WritePublic(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Impossibile assemblare il payload (fail-closed).", err)
			return
		}

		// Screening obbligatorio fail-closed dell'intero payload combinato tramite Shieldstral prima di chiamare Gemini.
		score, err := guardrail.EvaluatePromptInjection(r.Context(), assembledPayload)
		if err != nil {
			apierr.WritePublic(w, http.StatusBadGateway, "GUARDRAIL_ERROR", "Guardrail locale non disponibile (fail-closed).", err)
			return
		}
		if score >= threshold {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"verdict":           "FAIL",
				"injectionDetected": true,
				"guardrailScore":    score,
			})
			return
		}
		// TODO: inviare assembledPayload a Google Gemini API con structured JSON output e firmare AnalyzerAttestation Ed25519.
		// Nota di policy (AC-INT-CERT-01): l'LLM emette un'attestazione indipendente; può confermare o aggravare il rischio (PASS -> FAIL),
		// ma non può mai sovrascrivere o declassare un FAIL deterministico della SAST (enforced dal Runtime Monitor).
		apierr.WritePublic(w, http.StatusNotImplemented, "NOT_IMPLEMENTED", "Integrazione Gemini in fase di completamento.", nil)
	})

	if err := mtls.ServeService("llm-analyzer", addr, useMTLS, mux); err != nil {
		log.Fatalf("llm-analyzer exited: %v", err)
	}
}
