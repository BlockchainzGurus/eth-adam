package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/mail"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/mtls"
	"eth-adam/services/pkg/schema"
	"eth-adam/services/pkg/validate"
)

const (
	maxAuthBodyBytes = 32 << 10
	defaultTTL       = 15 * time.Minute
	hibpTimeout      = 5 * time.Second
)

var usernameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)

type authServer struct {
	store       authStore
	signingKey  []byte
	auditSalt   []byte
	sessionTTL  time.Duration
	hibpEnabled bool
	hibpBaseURL string
	httpClient  *http.Client
	dummyHash   string
	// WebAuthn RP and single-use ceremony store added for Step 3 (AAL2 passkeys) - AleStella01
	webauthn   *webauthn.WebAuthn
	ceremonies *ceremonyStore
	now        func() time.Time
}

type registerRequest struct {
	Username     string          `json:"username"`
	Email        string          `json:"email"`
	Password     string          `json:"password"`
	Role         schema.UserRole `json:"role"`
	ClientIPHash string          `json:"clientIpHash"`
}

type loginRequest struct {
	Identifier   string `json:"identifier"`
	Password     string `json:"password"`
	ClientIPHash string `json:"clientIpHash"`
}

type sessionTokenRequest struct {
	SessionToken string `json:"sessionToken"`
}

type logoutRequest struct {
	sessionTokenRequest
	ClientIPHash string `json:"clientIpHash"`
}

type loginResponse struct {
	SessionToken string      `json:"sessionToken"`
	ExpiresAt    time.Time   `json:"expiresAt"`
	User         userProfile `json:"user"`
}

type verifySessionResponse struct {
	Valid      bool                      `json:"valid"`
	User       userProfile               `json:"user"`
	AAL        schema.AuthAssuranceLevel `json:"aal"`
	HasPasskey bool                      `json:"hasPasskey"`
}

func newAuthServer(store authStore, signingKey, auditSalt []byte, ttl time.Duration, hibpEnabled bool, hibpBaseURL string, wa *webauthn.WebAuthn) (*authServer, error) {
	dummy, err := HashPassword("dummy-timing-equalizer-password")
	if err != nil {
		return nil, err
	}
	nowFn := func() time.Time { return time.Now().UTC() }
	return &authServer{
		store:       store,
		signingKey:  signingKey,
		auditSalt:   auditSalt,
		sessionTTL:  ttl,
		hibpEnabled: hibpEnabled,
		hibpBaseURL: hibpBaseURL,
		httpClient:  &http.Client{Timeout: hibpTimeout},
		dummyHash:   dummy,
		webauthn:    wa,
		ceremonies:  newCeremonyStore(nowFn),
		now:         nowFn,
	}, nil
}

func (s *authServer) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/auth/register", s.handleRegister)
	mux.HandleFunc("POST /v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /v1/auth/logout", s.handleLogout)
	mux.HandleFunc("POST /v1/auth/verify-session", s.handleVerifySession)
	// WebAuthn/FIDO2 AAL2 routes added for Step 3 - AleStella01
	mux.HandleFunc("POST /v1/auth/webauthn/register/begin", s.handleWebAuthnRegisterBegin)
	mux.HandleFunc("POST /v1/auth/webauthn/register/finish", s.handleWebAuthnRegisterFinish)
	mux.HandleFunc("POST /v1/auth/webauthn/login/begin", s.handleWebAuthnLoginBegin)
	mux.HandleFunc("POST /v1/auth/webauthn/login/finish", s.handleWebAuthnLoginFinish)
	return mux
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAuthBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", errors.New("unexpected trailing JSON"))
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func validateRegister(req *registerRequest) error {
	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)
	if !usernameRe.MatchString(req.Username) {
		return errors.New("invalid username")
	}
	if len(req.Email) < 5 || len(req.Email) > 254 {
		return errors.New("invalid email length")
	}
	parsed, err := mail.ParseAddress(req.Email)
	if err != nil || parsed.Address != req.Email {
		return errors.New("invalid email address")
	}
	if err := validate.SafeString(req.Password); err != nil {
		return err
	}
	if len(req.Password) < 12 || len(req.Password) > 128 {
		return errors.New("password length must be between 12 and 128")
	}
	if req.Role != schema.RoleDeveloper && req.Role != schema.RoleRequester {
		return errors.New("invalid role")
	}
	return validateOptionalIPHash(req.ClientIPHash)
}

func validateOptionalIPHash(hash string) error {
	if hash == "" {
		return nil
	}
	return validate.SHA256Hex(hash)
}

// audit mantiene best-effort gli eventi non critici; i flussi che creano o
// elevano una sessione usano auditWithError per non tornare successi non
// registrati sul log obbligatorio.
func (s *authServer) audit(ctx context.Context, ev auditEvent) {
	_ = s.auditWithError(ctx, ev)
}

func (s *authServer) auditWithError(ctx context.Context, ev auditEvent) error {
	// Il gateway invia uno SHA-256 senza salt, invertibile su tutto IPv4:
	// sul log finisce solo il suo HMAC.
	ip := ev.IPHash
	if ip == "" {
		ip = "gateway"
	}
	ev.IPHash = HashSessionToken(ip, s.auditSalt)
	if err := s.store.WriteAuditLog(ctx, ev); err != nil {
		log.Printf("[auth-audit] failed to write event=%s: %v", ev.EventType, err)
		return err
	}
	return nil
}

func (s *authServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	if err := validateRegister(&req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Dati di registrazione non validi.", err)
		return
	}

	if s.hibpEnabled {
		breached, err := CheckHIBP(r.Context(), s.httpClient, s.hibpBaseURL, req.Password)
		if err != nil {
			apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Verifica sicurezza password non disponibile.", err)
			return
		}
		if breached {
			s.audit(r.Context(), auditEvent{EventType: "REGISTER_BREACHED_PASSWORD", IPHash: req.ClientIPHash, Success: false})
			apierr.WritePublic(w, http.StatusUnprocessableEntity, "BREACHED_PASSWORD", "La password è presente in violazioni note.", nil)
			return
		}
	}

	hash, err := HashPassword(req.Password)
	if err != nil {
		apierr.WritePublic(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Impossibile completare la registrazione.", err)
		return
	}

	user, err := s.store.CreateUser(r.Context(), req.Username, req.Email, hash, req.Role)
	if err != nil {
		if errors.Is(err, errUserExists) {
			s.audit(r.Context(), auditEvent{EventType: "REGISTER_CONFLICT", IPHash: req.ClientIPHash, Success: false})
			apierr.WritePublic(w, http.StatusConflict, "CONFLICT", "Utente o email già registrati.", nil)
			return
		}
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", err)
		return
	}

	s.audit(r.Context(), auditEvent{UserID: user.UserID, EventType: "REGISTER", IPHash: req.ClientIPHash, Success: true, Metadata: map[string]any{"role": user.Role}})
	writeJSON(w, http.StatusCreated, user)
}

func validateLogin(req *loginRequest) error {
	req.Identifier = strings.TrimSpace(req.Identifier)
	if len(req.Identifier) < 3 || len(req.Identifier) > 254 || validate.SafeString(req.Identifier) != nil {
		return errors.New("invalid identifier")
	}
	if len(req.Password) < 1 || len(req.Password) > 128 || validate.SafeString(req.Password) != nil {
		return errors.New("invalid password")
	}
	return validate.SHA256Hex(req.ClientIPHash)
}

func (s *authServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	if err := validateLogin(&req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Dati di accesso non validi.", err)
		return
	}

	rec, err := s.store.FindUserByIdentifier(r.Context(), req.Identifier)
	if err != nil {
		if errors.Is(err, errNotFound) {
			_, _ = VerifyPassword(req.Password, s.dummyHash)
			if auditErr := s.auditWithError(r.Context(), auditEvent{EventType: "LOGIN_FAILED", IPHash: req.ClientIPHash, Success: false}); auditErr != nil {
				apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", auditErr)
				return
			}
			apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Credenziali non valide.", nil)
			return
		}
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", err)
		return
	}

	ok, verifyErr := VerifyPassword(req.Password, rec.PasswordHash)
	if verifyErr != nil || !ok || !rec.Profile.Active {
		if auditErr := s.auditWithError(r.Context(), auditEvent{UserID: rec.Profile.UserID, EventType: "LOGIN_FAILED", IPHash: req.ClientIPHash, Success: false}); auditErr != nil {
			apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", auditErr)
			return
		}
		apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Credenziali non valide.", verifyErr)
		return
	}

	token, err := GenerateSessionToken()
	if err != nil {
		apierr.WritePublic(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Impossibile creare la sessione.", err)
		return
	}
	expiresAt := s.now().Add(s.sessionTTL)
	tokenHash := HashSessionToken(token, s.signingKey)
	if err := s.store.CreateSession(r.Context(), tokenHash, rec.Profile.UserID, rec.Profile.Role, schema.AAL1, expiresAt); err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Impossibile salvare la sessione.", err)
		return
	}

	if auditErr := s.auditWithError(r.Context(), auditEvent{UserID: rec.Profile.UserID, EventType: "LOGIN_SUCCESS", IPHash: req.ClientIPHash, Success: true, Metadata: map[string]any{"aal": schema.AAL1}}); auditErr != nil {
		// Il contratto richiede l'audit sul login: se non posso registrarlo
		// annullo la sessione appena creata invece di restituirla al client.
		if _, _, deleteErr := s.store.DeleteSession(r.Context(), tokenHash); deleteErr != nil {
			log.Printf("[auth-audit] failed to roll back session after audit error: %v", deleteErr)
		}
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", auditErr)
		return
	}
	writeJSON(w, http.StatusOK, loginResponse{
		SessionToken: token,
		ExpiresAt:    expiresAt,
		User:         rec.Profile,
	})
}

func validateSessionToken(req *sessionTokenRequest) error {
	if len(req.SessionToken) < 32 {
		return errors.New("session token too short")
	}
	return validate.SafeString(req.SessionToken)
}

func (s *authServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	var req logoutRequest
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	if err := validateSessionToken(&req.sessionTokenRequest); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Token di sessione non valido.", err)
		return
	}
	if err := validateOptionalIPHash(req.ClientIPHash); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Payload non valido.", err)
		return
	}
	tokenHash := HashSessionToken(req.SessionToken, s.signingKey)
	userID, deleted, err := s.store.DeleteSession(r.Context(), tokenHash)
	if err != nil {
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Impossibile invalidare la sessione.", err)
		return
	}
	if deleted {
		s.audit(r.Context(), auditEvent{UserID: userID, EventType: "LOGOUT", IPHash: req.ClientIPHash, Success: true})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *authServer) handleVerifySession(w http.ResponseWriter, r *http.Request) {
	var req sessionTokenRequest
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	if err := validateSessionToken(&req); err != nil {
		apierr.WritePublic(w, http.StatusBadRequest, "BAD_REQUEST", "Token di sessione non valido.", err)
		return
	}
	tokenHash := HashSessionToken(req.SessionToken, s.signingKey)
	rec, err := s.store.VerifySession(r.Context(), tokenHash)
	if err != nil {
		if errors.Is(err, errNotFound) {
			apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Sessione non valida o scaduta.", nil)
			return
		}
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", err)
		return
	}
	writeJSON(w, http.StatusOK, verifySessionResponse{
		Valid:      true,
		User:       rec.User,
		AAL:        rec.AAL,
		HasPasskey: rec.HasPasskey,
	})
}

func mustEnvSecret(name string) string {
	v := os.Getenv(name)
	if v == "" || strings.HasPrefix(v, "CHANGE_ME_") {
		log.Fatalf("auth: missing or placeholder required env %s", name)
	}
	return v
}

func parseBoolEnv(name string, fallback bool) bool {
	raw := os.Getenv(name)
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback
	}
	return parsed
}

// parseSessionTTL avoids logging the raw SESSION_TTL env value to prevent log injection (gosec G706) - AleStella01
func parseSessionTTL() (time.Duration, error) {
	raw := os.Getenv("SESSION_TTL")
	if raw == "" {
		return defaultTTL, nil
	}
	parsed, err := time.ParseDuration(raw)
	if err != nil || parsed <= 0 {
		return 0, errors.New("invalid SESSION_TTL duration")
	}
	return parsed, nil
}

// run returns errors to main so defer store.Close() always runs instead of being bypassed by log.Fatalf (gocritic exitAfterDefer) - AleStella01
func run() error {
	addr := mtls.EnvOrDefault("SERVICE_ADDR", ":8443")
	useMTLS, err := mtls.RequireMTLSOrDevOverride()
	if err != nil {
		return err
	}

	dsn := mustEnvSecret("DATABASE_URL")
	signingKey := []byte(mustEnvSecret("SESSION_SIGNING_KEY"))
	auditSalt := []byte(mustEnvSecret("AUDIT_IP_SALT"))

	ttl, err := parseSessionTTL()
	if err != nil {
		return err
	}
	hibpEnabled := parseBoolEnv("HIBP_ENABLED", true)
	hibpBaseURL := mtls.EnvOrDefault("HIBP_BASE_URL", defaultHIBPBase)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	store, err := newPGStore(ctx, dsn)
	cancel()
	if err != nil {
		return err
	}
	defer store.Close()

	wa, err := newWebAuthnRP(
		mtls.EnvOrDefault("WEB_ORIGIN", defaultWebOrigin),
		os.Getenv("WEBAUTHN_RP_ID"),
		os.Getenv("WEBAUTHN_RP_ORIGINS"),
	)
	if err != nil {
		return err
	}

	srv, err := newAuthServer(store, signingKey, auditSalt, ttl, hibpEnabled, hibpBaseURL, wa)
	if err != nil {
		return err
	}

	root := http.NewServeMux()
	apiHandler := http.Handler(srv.routes())
	if useMTLS {
		apiHandler = mtls.RequireClientCN([]string{"gateway"}, apiHandler)
	}
	root.Handle("/v1/auth/", apiHandler)

	return mtls.ServeService("auth", addr, useMTLS, root)
}

func main() {
	if err := run(); err != nil {
		log.Fatalf("auth: %v", err)
	}
}
