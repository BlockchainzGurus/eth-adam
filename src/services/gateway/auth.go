package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
)

const maxGatewayAuthBodyBytes = 32 << 10

type publicRegisterRequest struct {
	Username string          `json:"username"`
	Email    string          `json:"email"`
	Password string          `json:"password"`
	Role     schema.UserRole `json:"role"`
}

type publicLoginRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
}

type publicWebAuthnRegisterBeginRequest struct {
	Label string `json:"label,omitempty"`
}

type publicWebAuthnRegisterFinishRequest struct {
	CeremonyID string          `json:"ceremonyId"`
	Credential json.RawMessage `json:"credential"`
	Label      string          `json:"label,omitempty"`
}

type publicWebAuthnLoginBeginRequest struct {
	Identifier string `json:"identifier,omitempty"`
}

type publicWebAuthnLoginFinishRequest struct {
	CeremonyID string          `json:"ceremonyId"`
	Credential json.RawMessage `json:"credential"`
}

func readGatewayBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, bool) {
	if r.Body == nil {
		return []byte{}, true
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido o troppo grande.", err)
		return nil, false
	}
	return body, true
}

func decodeGatewayJSON(body []byte, dst any, strict bool) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if strict {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("unexpected trailing JSON")
		}
		return err
	}
	return nil
}

func decodeRequiredGatewayJSON(w http.ResponseWriter, r *http.Request, dst any, strict bool, maxBytes int64) bool {
	body, ok := readGatewayBody(w, r, maxBytes)
	if !ok {
		return false
	}
	if err := decodeGatewayJSON(body, dst, strict); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
		return false
	}
	return true
}

func decodeOptionalGatewayJSON(w http.ResponseWriter, r *http.Request, dst any, strict bool) bool {
	body, ok := readGatewayBody(w, r, maxGatewayAuthBodyBytes)
	if !ok {
		return false
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return true
	}
	if err := decodeGatewayJSON(body, dst, strict); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
		return false
	}
	return true
}

func writeGatewayBody(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *gatewayServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	if !s.checkRateLimit(w, r, "") {
		return
	}
	var req publicRegisterRequest
	if !decodeRequiredGatewayJSON(w, r, &req, true, maxGatewayAuthBodyBytes) {
		return
	}
	status, header, body, err := s.callJSON(r.Context(), s.authBase, http.MethodPost, "/v1/auth/register", nil, struct {
		publicRegisterRequest
		ClientIPHash string `json:"clientIpHash"`
	}{req, clientIPHash(r)})
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", nil)
		return
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		s.writeUpstreamError(w, status, header, body)
		return
	}
	writeGatewayBody(w, status, body)
}

func (s *gatewayServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.checkRateLimit(w, r, "") {
		return
	}
	var req publicLoginRequest
	if !decodeRequiredGatewayJSON(w, r, &req, true, maxGatewayAuthBodyBytes) {
		return
	}
	internalRequest := struct {
		Identifier   string `json:"identifier"`
		Password     string `json:"password"`
		ClientIPHash string `json:"clientIpHash"`
	}{
		Identifier:   req.Identifier,
		Password:     req.Password,
		ClientIPHash: clientIPHash(r),
	}
	status, header, body, err := s.callJSON(r.Context(), s.authBase, http.MethodPost, "/v1/auth/login", nil, internalRequest)
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", nil)
		return
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		s.writeUpstreamError(w, status, header, body)
		return
	}
	var response internalLoginResponse
	// Il login password produce AAL1: un profilo inattivo, con ruolo o AAL
	// non valido non può ricevere il cookie di sessione.
	if err := json.Unmarshal(body, &response); err != nil || len(response.SessionToken) < 32 ||
		!validGatewayUser(response.User) || response.User.AAL != schema.AAL1 {
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Risposta non valida dal servizio identità.", nil)
		return
	}
	setSessionCookie(w, response.SessionToken, response.ExpiresAt, s.now())
	writeGatewayJSON(w, http.StatusOK, response.User)
}

func (s *gatewayServer) handleLogout(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	internalRequest := map[string]string{"sessionToken": sess.Token, "clientIpHash": clientIPHash(r)}
	status, header, body, err := s.callJSON(r.Context(), s.authBase, http.MethodPost, "/v1/auth/logout", nil, internalRequest)
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", nil)
		return
	}
	if status != http.StatusNoContent {
		if status >= http.StatusBadRequest {
			s.writeUpstreamError(w, status, header, body)
		} else {
			apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Risposta non valida dal servizio identità.", nil)
		}
		return
	}
	clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (s *gatewayServer) handleMe(w http.ResponseWriter, _ *http.Request, sess verifiedSession) {
	writeGatewayJSON(w, http.StatusOK, sess.User)
}

func (s *gatewayServer) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	var req publicWebAuthnRegisterBeginRequest
	if !decodeOptionalGatewayJSON(w, r, &req, false) {
		return
	}
	internalRequest := struct {
		UserID string `json:"userId"`
		Label  string `json:"label,omitempty"`
	}{UserID: sess.User.UserID, Label: req.Label}
	status, header, body, err := s.callJSON(r.Context(), s.authBase, http.MethodPost, "/v1/auth/webauthn/register/begin", nil, internalRequest)
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", nil)
		return
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		s.writeUpstreamError(w, status, header, body)
		return
	}
	writeGatewayBody(w, status, body)
}

func (s *gatewayServer) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request, sess verifiedSession) {
	var req publicWebAuthnRegisterFinishRequest
	if !decodeRequiredGatewayJSON(w, r, &req, false, maxGatewayAuthBodyBytes) {
		return
	}
	if req.CeremonyID == "" || len(req.Credential) == 0 || strings.TrimSpace(string(req.Credential)) == "null" {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Cerimonia o credenziale mancante.", nil)
		return
	}
	internalRequest := struct {
		UserID       string          `json:"userId"`
		SessionToken string          `json:"sessionToken"`
		CeremonyID   string          `json:"ceremonyId"`
		Credential   json.RawMessage `json:"credential"`
		Label        string          `json:"label,omitempty"`
		ClientIPHash string          `json:"clientIpHash"`
	}{
		UserID:       sess.User.UserID,
		SessionToken: sess.Token,
		CeremonyID:   req.CeremonyID,
		Credential:   req.Credential,
		Label:        req.Label,
		ClientIPHash: clientIPHash(r),
	}
	status, header, body, err := s.callJSON(r.Context(), s.authBase, http.MethodPost, "/v1/auth/webauthn/register/finish", nil, internalRequest)
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", nil)
		return
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		s.writeUpstreamError(w, status, header, body)
		return
	}
	var response verifySessionResponse
	if err := json.Unmarshal(body, &response); err != nil {
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Risposta non valida dal servizio identità.", nil)
		return
	}
	// Allineo il profilo al risultato della registration e applico lo stesso
	// validatore usato per verify-session prima di considerare acquisita la sessione AAL2.
	response.User.AAL = response.AAL
	response.User.HasPasskey = response.HasPasskey
	if !response.Valid || response.User.UserID != sess.User.UserID ||
		!validGatewayUser(response.User) || response.AAL != schema.AAL2 {
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Risposta non valida dal servizio identità.", nil)
		return
	}
	// La registration eleva in-place la stessa sessione: il cookie già
	// emesso al login conserva così la propria scadenza, invece di essere
	// reimpostato come cookie di sola sessione senza Expires/Max-Age.
	writeGatewayJSON(w, http.StatusOK, response.User)
}

func (s *gatewayServer) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request, sess *verifiedSession) {
	var req publicWebAuthnLoginBeginRequest
	if !decodeOptionalGatewayJSON(w, r, &req, true) {
		return
	}
	internalRequest := struct {
		Identifier   string `json:"identifier,omitempty"`
		SessionToken string `json:"sessionToken,omitempty"`
	}{Identifier: req.Identifier}
	if sess != nil {
		internalRequest.Identifier = ""
		internalRequest.SessionToken = sess.Token
	}
	status, header, body, err := s.callJSON(r.Context(), s.authBase, http.MethodPost, "/v1/auth/webauthn/login/begin", nil, internalRequest)
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", nil)
		return
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		s.writeUpstreamError(w, status, header, body)
		return
	}
	writeGatewayBody(w, status, body)
}

func (s *gatewayServer) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request, sess *verifiedSession) {
	var req publicWebAuthnLoginFinishRequest
	if !decodeRequiredGatewayJSON(w, r, &req, false, maxGatewayAuthBodyBytes) {
		return
	}
	if req.CeremonyID == "" || len(req.Credential) == 0 || strings.TrimSpace(string(req.Credential)) == "null" {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Cerimonia o asserzione mancante.", nil)
		return
	}
	internalRequest := struct {
		CeremonyID   string          `json:"ceremonyId"`
		SessionToken string          `json:"sessionToken,omitempty"`
		Credential   json.RawMessage `json:"credential"`
		ClientIPHash string          `json:"clientIpHash"`
	}{
		CeremonyID:   req.CeremonyID,
		Credential:   req.Credential,
		ClientIPHash: clientIPHash(r),
	}
	if sess != nil {
		internalRequest.SessionToken = sess.Token
	}
	status, header, body, err := s.callJSON(r.Context(), s.authBase, http.MethodPost, "/v1/auth/webauthn/login/finish", nil, internalRequest)
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", nil)
		return
	}
	if status < http.StatusOK || status >= http.StatusMultipleChoices {
		s.writeUpstreamError(w, status, header, body)
		return
	}
	var response internalLoginResponse
	// Anche il login passwordless deve restituire un profilo AAL2 completo:
	// profili incompleti, utenti inattivi o senza passkey vengono respinti.
	if err := json.Unmarshal(body, &response); err != nil || len(response.SessionToken) < 32 ||
		!validGatewayUser(response.User) || response.User.AAL != schema.AAL2 {
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Risposta non valida dal servizio identità.", nil)
		return
	}
	if sess != nil && response.SessionToken != sess.Token {
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Step-up della sessione non coerente.", nil)
		return
	}
	setSessionCookie(w, response.SessionToken, response.ExpiresAt, s.now())
	writeGatewayJSON(w, http.StatusOK, response.User)
}
