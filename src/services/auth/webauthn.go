package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	ceremonyTTL          = 5 * time.Minute
	ceremonyIDBytes      = 24
	maxPendingCeremonies = 10000
	defaultWebOrigin     = "https://localhost:8443"
	maxPasskeyLabelLen   = 100
)

type webAuthnUser struct {
	profile userProfile
	creds   []webauthn.Credential
}

func (u webAuthnUser) WebAuthnID() []byte                         { return []byte(u.profile.UserID) }
func (u webAuthnUser) WebAuthnName() string                       { return u.profile.Username }
func (u webAuthnUser) WebAuthnDisplayName() string                { return u.profile.Username }
func (u webAuthnUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

type pendingCeremony struct {
	kind      string
	userID    string
	label     string
	session   webauthn.SessionData
	expiresAt time.Time
}

// ceremonyStore holds single-use WebAuthn challenges in RAM with TTL expiration (anti-replay) - AleStella01
type ceremonyStore struct {
	mu      sync.Mutex
	entries map[string]pendingCeremony
	now     func() time.Time
}

func newCeremonyStore(nowFn func() time.Time) *ceremonyStore {
	return &ceremonyStore{
		entries: make(map[string]pendingCeremony),
		now:     nowFn,
	}
}

func (c *ceremonyStore) put(entry pendingCeremony) (string, error) {
	raw := make([]byte, ceremonyIDBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate ceremony id: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(raw)
	now := c.now()

	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range c.entries {
		if !v.expiresAt.After(now) {
			delete(c.entries, k)
		}
	}
	if len(c.entries) >= maxPendingCeremonies {
		return "", errors.New("too many active webauthn ceremonies")
	}
	entry.expiresAt = now.Add(ceremonyTTL)
	c.entries[id] = entry
	return id, nil
}

func (c *ceremonyStore) take(id, expectedKind string) (pendingCeremony, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[id]
	if !ok {
		return pendingCeremony{}, false
	}
	// Delete immediately so each WebAuthn challenge can be used at most once - AleStella01
	delete(c.entries, id)
	if entry.kind != expectedKind || !entry.expiresAt.After(c.now()) {
		return pendingCeremony{}, false
	}
	return entry, true
}

type webAuthnRegisterBeginRequest struct {
	UserID string `json:"userId"`
	Label  string `json:"label,omitempty"`
}

type webAuthnBeginResponse struct {
	CeremonyID string `json:"ceremonyId"`
	Options    any    `json:"options"`
}

type webAuthnRegisterFinishRequest struct {
	UserID       string          `json:"userId"`
	SessionToken string          `json:"sessionToken"`
	CeremonyID   string          `json:"ceremonyId"`
	Credential   json.RawMessage `json:"credential"`
	Label        string          `json:"label,omitempty"`
	ClientIPHash string          `json:"clientIpHash"`
}

type webAuthnLoginBeginRequest struct {
	Identifier   string `json:"identifier,omitempty"`
	SessionToken string `json:"sessionToken,omitempty"`
}

type webAuthnLoginFinishRequest struct {
	CeremonyID   string          `json:"ceremonyId"`
	SessionToken string          `json:"sessionToken,omitempty"`
	Credential   json.RawMessage `json:"credential"`
	ClientIPHash string          `json:"clientIpHash"`
}

func newWebAuthnRP(webOrigin, rpIDOverride, rpOriginsOverride string) (*webauthn.WebAuthn, error) {
	if webOrigin == "" {
		webOrigin = defaultWebOrigin
	}
	rpID := strings.TrimSpace(rpIDOverride)
	if rpID == "" {
		parsed, err := url.Parse(webOrigin)
		if err != nil || parsed.Hostname() == "" {
			return nil, fmt.Errorf("invalid WEB_ORIGIN for WebAuthn RPID: %w", err)
		}
		rpID = parsed.Hostname()
	}

	var origins []string
	if strings.TrimSpace(rpOriginsOverride) != "" {
		for _, item := range strings.Split(rpOriginsOverride, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				origins = append(origins, trimmed)
			}
		}
	} else {
		origins = []string{webOrigin}
	}

	return webauthn.New(&webauthn.Config{
		RPDisplayName: "eth-adam",
		RPID:          rpID,
		RPOrigins:     origins,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
		},
	})
}

func validateLabel(label string) (string, error) {
	trimmed := strings.TrimSpace(label)
	if trimmed == "" {
		return "Passkey", nil
	}
	if len(trimmed) > maxPasskeyLabelLen || validate.SafeString(trimmed) != nil {
		return "", errors.New("invalid passkey label")
	}
	return trimmed, nil
}

// validateAAL2Credential rende esplicito il requisito fail-closed di AAL2:
// una credential senza user verification non può elevare una sessione.
func validateAAL2Credential(cred *webauthn.Credential) error {
	if cred == nil {
		return errors.New("missing webauthn credential")
	}
	if !cred.Flags.UserVerified {
		return errors.New("user verification is required for AAL2")
	}
	return nil
}

func (s *authServer) loadWebAuthnUser(ctx context.Context, userID string) (webAuthnUser, error) {
	profile, err := s.store.FindUserByID(ctx, userID)
	if err != nil {
		return webAuthnUser{}, err
	}
	if !profile.Active {
		return webAuthnUser{}, errNotFound
	}
	creds, err := s.store.ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return webAuthnUser{}, err
	}
	return webAuthnUser{profile: profile, creds: creds}, nil
}

func (s *authServer) handleWebAuthnRegisterBegin(w http.ResponseWriter, r *http.Request) {
	var req webAuthnRegisterBeginRequest
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	if req.UserID == "" || validate.SafeString(req.UserID) != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "userId non valido.", nil)
		return
	}
	label, err := validateLabel(req.Label)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Etichetta passkey non valida.", err)
		return
	}

	wu, err := s.loadWebAuthnUser(r.Context(), req.UserID)
	if err != nil {
		if errors.Is(err, errNotFound) {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Utente non trovato.", nil)
			return
		}
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", err)
		return
	}

	options, sessionData, err := s.webauthn.BeginRegistration(
		wu,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			UserVerification: protocol.VerificationRequired,
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
		}),
	)
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Impossibile avviare registrazione Passkey.", err)
		return
	}

	ceremonyID, err := s.ceremonies.put(pendingCeremony{
		kind:    "register",
		userID:  wu.profile.UserID,
		label:   label,
		session: *sessionData,
	})
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Troppe cerimonie WebAuthn attive.", err)
		return
	}
	writeJSON(w, http.StatusOK, webAuthnBeginResponse{CeremonyID: ceremonyID, Options: options})
}

func validateRegisterFinish(req *webAuthnRegisterFinishRequest) error {
	if req.UserID == "" || len(req.SessionToken) < 32 || req.CeremonyID == "" || len(req.Credential) == 0 {
		return errors.New("missing required webauthn registration fields")
	}
	if validate.SafeString(req.UserID) != nil || validate.SafeString(req.SessionToken) != nil || validate.SafeString(req.CeremonyID) != nil {
		return errors.New("unsafe input in webauthn registration")
	}
	return validate.SHA256Hex(req.ClientIPHash)
}

func (s *authServer) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request) {
	var req webAuthnRegisterFinishRequest
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	if err := validateRegisterFinish(&req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload registrazione Passkey non valido.", err)
		return
	}

	tokenHash := HashSessionToken(req.SessionToken, s.signingKey)
	sess, err := s.store.VerifySession(r.Context(), tokenHash)
	if err != nil || sess.User.UserID != req.UserID {
		apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Sessione non valida.", err)
		return
	}

	ceremony, ok := s.ceremonies.take(req.CeremonyID, "register")
	if !ok || ceremony.userID != req.UserID {
		s.audit(r.Context(), auditEvent{UserID: req.UserID, EventType: "WEBAUTHN_REGISTER_FAILED", IPHash: req.ClientIPHash, Success: false})
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Cerimonia WebAuthn scaduta o non valida.", nil)
		return
	}

	label := ceremony.label
	if strings.TrimSpace(req.Label) != "" {
		label, err = validateLabel(req.Label)
		if err != nil {
			apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Etichetta passkey non valida.", err)
			return
		}
	}

	wu, err := s.loadWebAuthnUser(r.Context(), req.UserID)
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", err)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(req.Credential))
	if err != nil {
		s.audit(r.Context(), auditEvent{UserID: req.UserID, EventType: "WEBAUTHN_REGISTER_FAILED", IPHash: req.ClientIPHash, Success: false})
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Credenziale WebAuthn malformata.", err)
		return
	}
	cred, err := s.webauthn.CreateCredential(wu, ceremony.session, parsed)
	if err != nil {
		s.audit(r.Context(), auditEvent{UserID: req.UserID, EventType: "WEBAUTHN_REGISTER_FAILED", IPHash: req.ClientIPHash, Success: false})
		apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Verifica attestazione Passkey fallita.", err)
		return
	}
	// Anche la registration deve rifiutare una credential senza UV: AAL2 non
	// può derivare da un autenticatore che abbia solamente user presence.
	if err := validateAAL2Credential(cred); err != nil {
		s.audit(r.Context(), auditEvent{UserID: req.UserID, EventType: "WEBAUTHN_REGISTER_NO_UV", IPHash: req.ClientIPHash, Success: false})
		apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Verifica utente obbligatoria per AAL2.", err)
		return
	}

	if err := s.store.SaveWebAuthnCredential(r.Context(), req.UserID, label, *cred); err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Impossibile salvare la Passkey.", err)
		return
	}
	if err := s.store.ElevateSessionAAL(r.Context(), tokenHash, req.UserID, schema.AAL2); err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Impossibile elevare la sessione ad AAL2.", err)
		return
	}

	s.writeWebAuthnRegisterSuccess(w, r, &req, sess)
}

// writeWebAuthnRegisterSuccess completa l'elevazione solo dopo che l'evento
// success è stato registrato; in caso contrario ripristina AAL1.
func (s *authServer) writeWebAuthnRegisterSuccess(w http.ResponseWriter, r *http.Request, req *webAuthnRegisterFinishRequest, sess sessionRecord) {
	sess.User.AAL = schema.AAL2
	sess.User.HasPasskey = true
	if auditErr := s.auditWithError(r.Context(), auditEvent{UserID: req.UserID, EventType: "WEBAUTHN_REGISTER_SUCCESS", IPHash: req.ClientIPHash, Success: true, Metadata: map[string]any{"aal": schema.AAL2}}); auditErr != nil {
		s.rollbackAAL2Session(r.Context(), req.SessionToken, req.UserID, true)
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", auditErr)
		return
	}
	writeJSON(w, http.StatusOK, verifySessionResponse{
		Valid:      true,
		User:       sess.User,
		AAL:        schema.AAL2,
		HasPasskey: true,
	})
}

func (s *authServer) loginBeginUserByID(ctx context.Context, userID string) (webAuthnUser, bool, int, error) {
	wu, err := s.loadWebAuthnUser(ctx, userID)
	if err != nil {
		if errors.Is(err, errNotFound) {
			return webAuthnUser{}, false, http.StatusNotFound, errNotFound
		}
		// Un guasto del repository non equivale a un utente inesistente:
		// va segnalato come servizio non disponibile (503).
		return webAuthnUser{}, false, http.StatusServiceUnavailable, err
	}
	if len(wu.creds) == 0 {
		return webAuthnUser{}, false, http.StatusNotFound, errNotFound
	}
	return wu, true, http.StatusOK, nil
}

func (s *authServer) resolveSessionLoginBeginUser(ctx context.Context, token string) (webAuthnUser, bool, int, error) {
	if len(token) < 32 || validate.SafeString(token) != nil {
		return webAuthnUser{}, false, http.StatusBadRequest, errors.New("invalid session token")
	}
	sess, err := s.store.VerifySession(ctx, HashSessionToken(token, s.signingKey))
	if err != nil {
		if errors.Is(err, errNotFound) {
			return webAuthnUser{}, false, http.StatusBadRequest, err
		}
		return webAuthnUser{}, false, http.StatusServiceUnavailable, err
	}
	return s.loginBeginUserByID(ctx, sess.User.UserID)
}

func (s *authServer) resolveIdentifierLoginBeginUser(ctx context.Context, identifier string) (webAuthnUser, bool, int, error) {
	id := strings.TrimSpace(identifier)
	if len(id) < 3 || len(id) > 254 || validate.SafeString(id) != nil {
		return webAuthnUser{}, false, http.StatusBadRequest, errors.New("invalid identifier")
	}
	rec, err := s.store.FindUserByIdentifier(ctx, id)
	if err != nil {
		if errors.Is(err, errNotFound) {
			return webAuthnUser{}, false, http.StatusNotFound, err
		}
		return webAuthnUser{}, false, http.StatusServiceUnavailable, err
	}
	return s.loginBeginUserByID(ctx, rec.Profile.UserID)
}

func (s *authServer) resolveLoginBeginUser(ctx context.Context, req webAuthnLoginBeginRequest) (webAuthnUser, bool, int, error) {
	if req.SessionToken != "" {
		return s.resolveSessionLoginBeginUser(ctx, req.SessionToken)
	}
	if strings.TrimSpace(req.Identifier) != "" {
		return s.resolveIdentifierLoginBeginUser(ctx, req.Identifier)
	}
	return webAuthnUser{}, false, http.StatusOK, nil
}

func (s *authServer) handleWebAuthnLoginBegin(w http.ResponseWriter, r *http.Request) {
	var req webAuthnLoginBeginRequest
	if r.Body != nil && r.ContentLength != 0 {
		if !decodeStrictJSON(w, r, &req) {
			return
		}
	}

	wu, bound, status, err := s.resolveLoginBeginUser(r.Context(), req)
	if err != nil {
		code := "BAD_REQUEST"
		message := "Impossibile avviare la verifica Passkey."
		switch status {
		case http.StatusNotFound:
			code = "NOT_FOUND"
			message = "Utente o Passkey non trovati."
		case http.StatusServiceUnavailable:
			code = "SERVICE_UNAVAILABLE"
			message = "Servizio identità temporaneamente non disponibile."
		}
		apierr.WritePublic(w, status, code, message, err)
		return
	}

	var (
		options     *protocol.CredentialAssertion
		sessionData *webauthn.SessionData
		userID      string
	)
	if bound {
		userID = wu.profile.UserID
		options, sessionData, err = s.webauthn.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationRequired))
	} else {
		options, sessionData, err = s.webauthn.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Impossibile avviare verifica Passkey.", err)
		return
	}

	ceremonyID, err := s.ceremonies.put(pendingCeremony{
		kind:    "login",
		userID:  userID,
		session: *sessionData,
	})
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Troppe cerimonie WebAuthn attive.", err)
		return
	}
	writeJSON(w, http.StatusOK, webAuthnBeginResponse{CeremonyID: ceremonyID, Options: options})
}

func validateLoginFinish(req *webAuthnLoginFinishRequest) error {
	if req.CeremonyID == "" || len(req.Credential) == 0 {
		return errors.New("missing required webauthn login fields")
	}
	if validate.SafeString(req.CeremonyID) != nil {
		return errors.New("unsafe ceremonyId")
	}
	if req.SessionToken != "" && (len(req.SessionToken) < 32 || validate.SafeString(req.SessionToken) != nil) {
		return errors.New("invalid sessionToken")
	}
	return validate.SHA256Hex(req.ClientIPHash)
}

func (s *authServer) verifyWebAuthnAssertion(ctx context.Context, ceremony pendingCeremony, parsed *protocol.ParsedCredentialAssertionData) (userProfile, *webauthn.Credential, error) {
	if ceremony.userID != "" {
		wu, err := s.loadWebAuthnUser(ctx, ceremony.userID)
		if err != nil {
			return userProfile{}, nil, err
		}
		cred, err := s.webauthn.ValidateLogin(wu, ceremony.session, parsed)
		if err != nil {
			return userProfile{}, nil, err
		}
		return wu.profile, cred, nil
	}

	var matched userProfile
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		profile, err := s.store.FindUserByCredentialID(ctx, rawID)
		if err != nil {
			return nil, err
		}
		if len(userHandle) > 0 && string(userHandle) != profile.UserID {
			return nil, errors.New("user handle mismatch")
		}
		wu, err := s.loadWebAuthnUser(ctx, profile.UserID)
		if err != nil {
			return nil, err
		}
		matched = wu.profile
		return wu, nil
	}
	_, cred, err := s.webauthn.ValidatePasskeyLogin(handler, ceremony.session, parsed)
	if err != nil {
		return userProfile{}, nil, err
	}
	// In discoverable login il handler deve aver risolto un utente:
	// senza userId non è sicuro creare o elevare una sessione AAL2.
	if matched.UserID == "" || cred == nil {
		return userProfile{}, nil, errors.New("webauthn user not resolved")
	}
	return matched, cred, nil
}

// rollbackAAL2Session annulla un'elevazione AAL2 non auditata. Per uno
// step-up di una sessione esistente si ripristina AAL1; per una nuova
// sessione la si elimina.
// Se il ripristino non riesce, la sessione viene eliminata fail-closed.
func (s *authServer) rollbackAAL2Session(ctx context.Context, token, userID string, stepUp bool) {
	tokenHash := HashSessionToken(token, s.signingKey)
	if stepUp {
		if err := s.store.ElevateSessionAAL(ctx, tokenHash, userID, schema.AAL1); err != nil {
			log.Printf("[auth-audit] failed to restore AAL1 after audit error: %v", err)
			if _, _, deleteErr := s.store.DeleteSession(ctx, tokenHash); deleteErr != nil {
				log.Printf("[auth-audit] failed to delete session after rollback error: %v", deleteErr)
			}
		}
		return
	}
	if _, _, err := s.store.DeleteSession(ctx, tokenHash); err != nil {
		log.Printf("[auth-audit] failed to delete new session after audit error: %v", err)
	}
}

func (s *authServer) issueOrElevateAAL2Session(ctx context.Context, reqToken string, user userProfile) (string, time.Time, bool, error) {
	if reqToken != "" {
		tokenHash := HashSessionToken(reqToken, s.signingKey)
		sess, err := s.store.VerifySession(ctx, tokenHash)
		if err != nil || sess.User.UserID != user.UserID {
			return "", time.Time{}, true, errNotFound
		}
		if err := s.store.ElevateSessionAAL(ctx, tokenHash, user.UserID, schema.AAL2); err != nil {
			return "", time.Time{}, true, err
		}
		return reqToken, sess.ExpiresAt, true, nil
	}
	token, err := GenerateSessionToken()
	if err != nil {
		return "", time.Time{}, false, err
	}
	expiresAt := s.now().Add(s.sessionTTL)
	if err := s.store.CreateSession(ctx, HashSessionToken(token, s.signingKey), user.UserID, user.Role, schema.AAL2, expiresAt); err != nil {
		return "", time.Time{}, false, err
	}
	return token, expiresAt, false, nil
}

func (s *authServer) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request) {
	var req webAuthnLoginFinishRequest
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	if err := validateLoginFinish(&req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload verifica Passkey non valido.", err)
		return
	}

	ceremony, ok := s.ceremonies.take(req.CeremonyID, "login")
	if !ok {
		s.audit(r.Context(), auditEvent{EventType: "WEBAUTHN_LOGIN_FAILED", IPHash: req.ClientIPHash, Success: false})
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Cerimonia WebAuthn scaduta o non valida.", nil)
		return
	}

	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(req.Credential))
	if err != nil {
		s.audit(r.Context(), auditEvent{EventType: "WEBAUTHN_LOGIN_FAILED", IPHash: req.ClientIPHash, Success: false})
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Asserzione WebAuthn malformata.", err)
		return
	}

	user, cred, err := s.verifyWebAuthnAssertion(r.Context(), ceremony, parsed)
	if err != nil {
		s.audit(r.Context(), auditEvent{UserID: ceremony.userID, EventType: "WEBAUTHN_LOGIN_FAILED", IPHash: req.ClientIPHash, Success: false})
		apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Verifica Passkey fallita.", err)
		return
	}
	// La libreria controlla UV durante ValidateLogin, ma manteniamo anche qui
	// il controllo fail-closed prima di aggiornare contatore e sessione.
	if err := validateAAL2Credential(cred); err != nil {
		s.audit(r.Context(), auditEvent{UserID: user.UserID, EventType: "WEBAUTHN_LOGIN_NO_UV", IPHash: req.ClientIPHash, Success: false})
		apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Verifica utente obbligatoria per AAL2.", err)
		return
	}
	if cred.Authenticator.CloneWarning {
		s.audit(r.Context(), auditEvent{UserID: user.UserID, EventType: "WEBAUTHN_LOGIN_CLONE_DETECTED", IPHash: req.ClientIPHash, Success: false})
		apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Anomalia contatore Passkey rilevata.", nil)
		return
	}
	if err := s.store.UpdateWebAuthnCredentialUsage(r.Context(), cred.ID, cred.Authenticator.SignCount, cred.Flags.BackupState); err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Impossibile aggiornare la Passkey.", err)
		return
	}

	token, expiresAt, stepUp, err := s.issueOrElevateAAL2Session(r.Context(), req.SessionToken, user)
	if err != nil {
		if errors.Is(err, errNotFound) {
			apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Sessione non valida per lo step-up.", nil)
			return
		}
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Impossibile emettere la sessione AAL2.", err)
		return
	}

	user.AAL = schema.AAL2
	user.HasPasskey = true
	if auditErr := s.auditWithError(r.Context(), auditEvent{
		UserID:    user.UserID,
		EventType: "WEBAUTHN_LOGIN_SUCCESS",
		IPHash:    req.ClientIPHash,
		Success:   true,
		Metadata:  map[string]any{"aal": schema.AAL2, "stepUp": stepUp},
	}); auditErr != nil {
		s.rollbackAAL2Session(r.Context(), token, user.UserID, stepUp)
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", auditErr)
		return
	}
	writeJSON(w, http.StatusOK, loginResponse{
		SessionToken: token,
		ExpiresAt:    expiresAt,
		User:         user,
	})
}
