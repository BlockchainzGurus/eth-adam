package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	apierr "eth-adam/services/pkg/errors"
	"eth-adam/services/pkg/schema"
)

const (
	maxUpstreamJSONBytes = 2 << 20
	maxRetryAfterSeconds = 3600

	defaultUpstreamTimeout = 30 * time.Second
	// Sotto l'HTTP_WRITE_TIMEOUT di 110 s: la revoca aspetta la conferma on-chain.
	defaultRevokeTimeout = 100 * time.Second
)

var errInvalidSession = errors.New("invalid session")

type gatewayUser struct {
	UserID     string                    `json:"userId"`
	Username   string                    `json:"username"`
	Email      string                    `json:"email"`
	Role       schema.UserRole           `json:"role"`
	AAL        schema.AuthAssuranceLevel `json:"aal"`
	HasPasskey bool                      `json:"hasPasskey"`
	Active     bool                      `json:"active"`
	CreatedAt  time.Time                 `json:"createdAt"`
}

type verifiedSession struct {
	Token      string
	User       gatewayUser
	AAL        schema.AuthAssuranceLevel
	HasPasskey bool
}

type verifySessionResponse struct {
	Valid      bool                      `json:"valid"`
	User       gatewayUser               `json:"user"`
	AAL        schema.AuthAssuranceLevel `json:"aal"`
	HasPasskey bool                      `json:"hasPasskey"`
}

type internalLoginResponse struct {
	SessionToken string      `json:"sessionToken"`
	ExpiresAt    time.Time   `json:"expiresAt"`
	User         gatewayUser `json:"user"`
}

// validGatewayUser è il controllo comune sulle risposte di auth: un profilo
// incompleto o incoerente non deve mai trasformarsi in una sessione valida.
func validGatewayUser(user gatewayUser) bool {
	if user.UserID == "" || !user.Active ||
		(user.Role != schema.RoleDeveloper && user.Role != schema.RoleRequester) ||
		(user.AAL != schema.AAL1 && user.AAL != schema.AAL2) {
		return false
	}
	// AAL2 senza passkey è uno stato impossibile e va respinto, non propagato.
	return user.AAL != schema.AAL2 || user.HasPasskey
}

type gatewayServer struct {
	authBase     *url.URL
	verifierBase *url.URL
	oracleBase   *url.URL
	client       *http.Client
	now          func() time.Time
	// Mappe separate: un'ondata di IP non esaurisce lo spazio delle sessioni.
	ipLimiter       *rateLimiter
	sessionLimiter  *rateLimiter
	upstreamTimeout time.Duration
	revokeTimeout   time.Duration
}

type sessionHandler func(http.ResponseWriter, *http.Request, verifiedSession)
type optionalSessionHandler func(http.ResponseWriter, *http.Request, *verifiedSession)

func newGatewayServer(authURL, verifierURL, oracleURL string, client *http.Client) (*gatewayServer, error) {
	authBase, err := parseGatewayURL("AUTH_SERVICE_URL", authURL)
	if err != nil {
		return nil, err
	}
	verifierBase, err := parseGatewayURL("VERIFIER_SERVICE_URL", verifierURL)
	if err != nil {
		return nil, err
	}
	oracleBase, err := parseGatewayURL("ORACLE_SERVICE_URL", oracleURL)
	if err != nil {
		return nil, err
	}
	// I limiti sono applicati per richiesta: un Client.Timeout taglierebbe la revoca.
	var upstream http.Client
	if client != nil {
		upstream = *client
		upstream.Timeout = 0
	}

	limit := defaultRateLimit
	if raw := os.Getenv("RATE_LIMIT"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	window := defaultRateWindow
	if raw := os.Getenv("RATE_LIMIT_WINDOW"); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			window = parsed
		}
	}

	return &gatewayServer{
		authBase:        authBase,
		verifierBase:    verifierBase,
		oracleBase:      oracleBase,
		client:          &upstream,
		now:             time.Now,
		ipLimiter:       newRateLimiter(limit, window, time.Now),
		sessionLimiter:  newRateLimiter(limit, window, time.Now),
		upstreamTimeout: defaultUpstreamTimeout,
		revokeTimeout:   defaultRevokeTimeout,
	}, nil
}

func parseGatewayURL(name, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("%s must be an absolute HTTP(S) URL", name)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("%s must not contain credentials, query, fragment or path", name)
	}
	u.Path = ""
	return u, nil
}

func (s *gatewayServer) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/healthz", s.handleHealth)

	mux.HandleFunc("POST /api/v1/auth/register", s.handleRegister)
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.protected("", false, false, s.handleLogout))
	mux.HandleFunc("GET /api/v1/auth/me", s.protected("", false, false, s.handleMe))
	mux.HandleFunc("POST /api/v1/auth/webauthn/register/begin", s.protected("", false, true, s.handleWebAuthnRegisterBegin))
	mux.HandleFunc("POST /api/v1/auth/webauthn/register/finish", s.protected("", false, true, s.handleWebAuthnRegisterFinish))
	mux.HandleFunc("POST /api/v1/auth/webauthn/login/begin", s.optionalSession(true, s.handleWebAuthnLoginBegin))
	mux.HandleFunc("POST /api/v1/auth/webauthn/login/finish", s.optionalSession(true, s.handleWebAuthnLoginFinish))

	mux.HandleFunc("POST /api/v1/jobs/prepare", s.protected(schema.RoleDeveloper, false, true, s.handlePrepare))
	mux.HandleFunc("POST /api/v1/jobs/{jobId}/confirm", s.protected(schema.RoleDeveloper, false, true, s.handleConfirm))
	mux.HandleFunc("POST /api/v1/jobs/{jobId}/cancel", s.protected(schema.RoleDeveloper, false, false, s.handleCancel))
	mux.HandleFunc("GET /api/v1/jobs", s.protected(schema.RoleDeveloper, false, false, s.handleListJobs))
	mux.HandleFunc("GET /api/v1/jobs/{jobId}", s.protected(schema.RoleDeveloper, false, false, s.handleGetJob))

	mux.HandleFunc("GET /api/v1/notifications", s.protected(schema.RoleDeveloper, false, false, s.handleListNotifications))
	mux.HandleFunc("POST /api/v1/notifications/{notificationId}/read", s.protected(schema.RoleDeveloper, false, false, s.handleMarkNotificationRead))

	mux.HandleFunc("GET /api/v1/certificates/lookup", s.protected("", false, false, s.handleLookupCertificate))
	mux.HandleFunc("GET /api/v1/certificates", s.protected(schema.RoleDeveloper, false, false, s.handleListCertificates))
	mux.HandleFunc("GET /api/v1/certificates/{certHash}", s.protected("", false, false, s.handleGetCertificate))
	mux.HandleFunc("GET /api/v1/certificates/{certHash}/metadata", s.protected("", false, false, s.handleGetCertificateMetadata))
	mux.HandleFunc("GET /api/v1/certificates/{certHash}/sbom", s.protected("", false, false, s.handleGetCertificateSBOM))
	mux.HandleFunc("POST /api/v1/certificates/{certHash}/revoke", s.protected(schema.RoleDeveloper, true, true, s.handleRevokeCertificate))

	mux.HandleFunc("/", s.handleNotFound)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/v1/") && !csrfAllowed(r) {
			apierr.WritePublic(w, http.StatusForbidden, "FORBIDDEN", "Verifica CSRF fallita.", nil)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *gatewayServer) protected(role schema.UserRole, requireAAL2, rateLimited bool, next sessionHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rateLimited && !s.checkIPRateLimit(w, r) {
			return
		}
		sess, ok := s.requireSession(w, r)
		if !ok {
			return
		}
		if role != "" && sess.User.Role != role {
			apierr.WritePublic(w, http.StatusForbidden, "FORBIDDEN", "Ruolo non autorizzato per questa operazione.", nil)
			return
		}
		if requireAAL2 && sess.AAL != schema.AAL2 {
			apierr.WritePublic(w, http.StatusForbidden, "STEP_UP_REQUIRED", "Operazione critica: è richiesta una sessione AAL2.", nil)
			return
		}
		if rateLimited && !s.checkSessionRateLimit(w, sess.Token) {
			return
		}
		next(w, r, sess)
	}
}

func (s *gatewayServer) optionalSession(rateLimited bool, next optionalSessionHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if rateLimited && !s.checkIPRateLimit(w, r) {
			return
		}
		token, hasCookie := sessionTokenFromRequest(r)
		if !hasCookie {
			next(w, r, nil)
			return
		}
		sess, status, err := s.verifySession(r.Context(), token)
		if err != nil {
			if status == http.StatusUnauthorized {
				// Un cookie scaduto non deve bloccare il login passwordless:
				// lo rimuoviamo e proseguiamo come richiesta anonima.
				clearSessionCookie(w)
				next(w, r, nil)
				return
			}
			s.writeSessionError(w, status)
			return
		}
		if rateLimited && !s.checkSessionRateLimit(w, sess.Token) {
			return
		}
		next(w, r, &sess)
	}
}

func (s *gatewayServer) writeSessionError(w http.ResponseWriter, status int) {
	switch status {
	case http.StatusUnauthorized:
		apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Sessione assente o non valida.", nil)
	case http.StatusServiceUnavailable:
		apierr.WritePublic(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Servizio identità temporaneamente non disponibile.", nil)
	default:
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Risposta non valida dal servizio identità.", nil)
	}
}

func (s *gatewayServer) requireSession(w http.ResponseWriter, r *http.Request) (verifiedSession, bool) {
	token, ok := sessionTokenFromRequest(r)
	if !ok {
		apierr.WritePublic(w, http.StatusUnauthorized, "UNAUTHORIZED", "Sessione assente o non valida.", nil)
		return verifiedSession{}, false
	}
	sess, status, err := s.verifySession(r.Context(), token)
	if err != nil {
		s.writeSessionError(w, status)
		return verifiedSession{}, false
	}
	return sess, true
}

func (s *gatewayServer) verifySession(ctx context.Context, token string) (verifiedSession, int, error) {
	status, _, body, err := s.callJSON(ctx, s.authBase, http.MethodPost, "/v1/auth/verify-session", nil, map[string]string{"sessionToken": token})
	if err != nil {
		return verifiedSession{}, http.StatusServiceUnavailable, err
	}
	if status == http.StatusUnauthorized || status == http.StatusBadRequest {
		// 400 da verify-session indica un token di cookie malformato; anche
		// in questo caso la sessione è semplicemente non valida.
		return verifiedSession{}, http.StatusUnauthorized, errInvalidSession
	}
	if status != http.StatusOK {
		return verifiedSession{}, http.StatusBadGateway, fmt.Errorf("verify-session returned status %d", status)
	}
	var response verifySessionResponse
	if err := json.Unmarshal(body, &response); err != nil {
		return verifiedSession{}, http.StatusBadGateway, fmt.Errorf("decode verify-session: %w", err)
	}
	// Allineo il profilo al livello restituito dal servizio e lo valido una
	// sola volta, così verify-session non accetta stati AAL2 incoerenti.
	response.User.AAL = response.AAL
	response.User.HasPasskey = response.HasPasskey
	if !response.Valid || !validGatewayUser(response.User) ||
		(response.AAL != schema.AAL1 && response.AAL != schema.AAL2) {
		return verifiedSession{}, http.StatusBadGateway, errors.New("invalid verify-session payload")
	}
	return verifiedSession{
		Token:      token,
		User:       response.User,
		AAL:        response.AAL,
		HasPasskey: response.HasPasskey,
	}, http.StatusOK, nil
}

func (s *gatewayServer) callJSON(ctx context.Context, base *url.URL, method, path string, query url.Values, body any) (int, http.Header, []byte, error) {
	var payload []byte
	var err error
	if body != nil {
		payload, err = json.Marshal(body)
		if err != nil {
			return 0, nil, nil, fmt.Errorf("encode upstream request: %w", err)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, s.upstreamTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, gatewayEndpoint(base, path, query), bytes.NewReader(payload))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("build upstream request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Request-ID", newRequestID())
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamJSONBytes+1))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("read upstream response: %w", err)
	}
	if len(data) > maxUpstreamJSONBytes {
		return 0, nil, nil, errors.New("upstream JSON response too large")
	}
	return resp.StatusCode, resp.Header, data, nil
}

func (s *gatewayServer) doUpstream(r *http.Request, base *url.URL, method, path string, query url.Values, body []byte) (*http.Response, error) {
	// #nosec G704 -- base is parsed and allowlisted at startup; paths are constants or strict path-parameter regexes.
	req, err := http.NewRequestWithContext(r.Context(), method, gatewayEndpoint(base, path, query), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build upstream request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Request-ID", requestID(r))
	// #nosec G704 -- the request URL is constructed from the validated service base and strict route parameters.
	return s.client.Do(req)
}

func gatewayEndpoint(base *url.URL, path string, query url.Values) string {
	u := *base
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	u.Path = path
	u.RawQuery = query.Encode()
	return u.String()
}

func (s *gatewayServer) proxy(w http.ResponseWriter, r *http.Request, base *url.URL, path string, query url.Values, body []byte) {
	s.proxyWithin(s.upstreamTimeout, w, r, base, path, query, body)
}

// proxyWithin limita l'intera chiamata upstream, lettura del corpo compresa.
func (s *gatewayServer) proxyWithin(limit time.Duration, w http.ResponseWriter, r *http.Request, base *url.URL, path string, query url.Values, body []byte) {
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	r = r.WithContext(ctx)
	resp, err := s.doUpstream(r, base, r.Method, path, query, body)
	if err != nil {
		apierr.WritePublic(w, http.StatusBadGateway, "UPSTREAM_ERROR", "Servizio upstream non disponibile.", nil)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	s.writeProxyResponse(w, resp)
}

const maxUpstreamErrorBodyBytes = 64 << 10

func (s *gatewayServer) writeProxyResponse(w http.ResponseWriter, resp *http.Response) {
	if resp.StatusCode >= http.StatusBadRequest {
		// Leggo al massimo una risposta d'errore bounded: se è troncata o troppo
		// grande uso direttamente il messaggio pubblico generico.
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamErrorBodyBytes+1))
		if err != nil || len(body) > maxUpstreamErrorBodyBytes {
			s.writeUpstreamError(w, resp.StatusCode, resp.Header, nil)
			return
		}
		s.writeUpstreamError(w, resp.StatusCode, resp.Header, body)
		return
	}

	copyUpstreamHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// isPublicUpstreamCode consente di conservare solo codici di errore già
// definiti dal contratto pubblico, mai un codice o un messaggio arbitrario
// proveniente da un servizio interno.
func isPublicUpstreamCode(code string) bool {
	switch code {
	case "BAD_REQUEST", "INVALID_JSON", "INVALID_REPO", "INVALID_REPO_URL",
		"INVALID_COMMIT_SHA", "UNSAFE_INPUT", "UNAUTHORIZED", "FORBIDDEN",
		"STEP_UP_REQUIRED", "NOT_FOUND", "CONFLICT", "JOB_STATE_CONFLICT",
		"SANDBOX_BUSY", "BREACHED_PASSWORD", "PROMPT_INJECTION_DETECTED",
		"RATE_LIMITED", "GUARDRAIL_ERROR", "UPSTREAM_ERROR", "SERVICE_UNAVAILABLE",
		"COMMIT_NOT_ON_DEFAULT_BRANCH", "REPO_NOT_ACCESSIBLE":
		return true
	default:
		return false
	}
}

func publicCodeMessage(code string) string {
	switch code {
	case "BREACHED_PASSWORD":
		return "La password è presente in violazioni note."
	case "INVALID_REPO", "INVALID_REPO_URL":
		return "URL repository non valido."
	case "INVALID_COMMIT_SHA":
		return "Commit SHA non valido."
	case "UNSAFE_INPUT":
		return "Campo non valido."
	case "STEP_UP_REQUIRED":
		return "Operazione critica: è richiesta una sessione AAL2."
	case "COMMIT_NOT_ON_DEFAULT_BRANCH":
		return "Il commit non appartiene al branch di default."
	case "REPO_NOT_ACCESSIBLE":
		return "Repository o commit non accessibile su GitHub."
	default:
		return ""
	}
}

func (s *gatewayServer) writeUpstreamError(w http.ResponseWriter, status int, header http.Header, body []byte) {
	// Un 5xx dell'upstream non è una risposta pubblica documentata: lo
	// trasformo in 502 (o mantengo 503 per una dipendenza temporaneamente
	// non disponibile), senza propagare status o payload interni.
	publicStatus := status
	if publicStatus == http.StatusServiceUnavailable {
		// 503 è già un codice pubblico previsto dal contratto.
	} else if publicStatus < http.StatusBadRequest || publicStatus >= http.StatusInternalServerError {
		publicStatus = http.StatusBadGateway
	}
	code, message := upstreamError(publicStatus)
	forwardRetryAfter(w, publicStatus, header)

	// Il codice può essere preservato solo se appartiene all'allowlist
	// pubblica; il testo upstream non viene mai inoltrato al client.
	var payload struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(body, &payload) == nil && isPublicUpstreamCode(payload.Code) {
		code = payload.Code
		if specific := publicCodeMessage(code); specific != "" {
			message = specific
		}
	}
	apierr.WritePublic(w, publicStatus, code, message, nil)
}

// forwardRetryAfter inoltra l'attesa suggerita solo su 429 e 503: il valore
// upstream è testo non fidato e passa solo come intero tra 1 e 3600.
func forwardRetryAfter(w http.ResponseWriter, status int, header http.Header) {
	if status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable {
		return
	}
	seconds, err := strconv.ParseUint(header.Get("Retry-After"), 10, 32)
	if err != nil || seconds < 1 || seconds > maxRetryAfterSeconds {
		return
	}
	w.Header().Set("Retry-After", strconv.FormatUint(seconds, 10))
}

func upstreamError(status int) (string, string) {
	switch status {
	case http.StatusBadRequest:
		return "BAD_REQUEST", "Richiesta non valida."
	case http.StatusUnauthorized:
		return "UNAUTHORIZED", "Autenticazione richiesta."
	case http.StatusForbidden:
		return "FORBIDDEN", "Operazione non autorizzata."
	case http.StatusNotFound:
		return "NOT_FOUND", "Risorsa non trovata."
	case http.StatusConflict:
		return "CONFLICT", "Conflitto di stato."
	case http.StatusUnprocessableEntity:
		return "UNPROCESSABLE_ENTITY", "Dati non validi."
	case http.StatusTooManyRequests:
		return "RATE_LIMITED", "Limite di richiesta superato. Riprova più tardi."
	case http.StatusServiceUnavailable:
		return "SERVICE_UNAVAILABLE", "Servizio temporaneamente non disponibile."
	default:
		return "UPSTREAM_ERROR", "Servizio upstream non disponibile."
	}
}

func copyUpstreamHeaders(dst, src http.Header) {
	for key, values := range src {
		canonical := http.CanonicalHeaderKey(key)
		if canonical == "Set-Cookie" || canonical == "Retry-After" || canonical == "Content-Length" || canonical == "Connection" ||
			canonical == "Keep-Alive" || canonical == "Proxy-Authenticate" || canonical == "Proxy-Authorization" ||
			canonical == "Te" || canonical == "Trailer" || canonical == "Transfer-Encoding" || canonical == "Upgrade" {
			continue
		}
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func writeGatewayJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *gatewayServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeGatewayJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "gateway"})
}

func (s *gatewayServer) handleNotFound(w http.ResponseWriter, _ *http.Request) {
	apierr.WritePublic(w, http.StatusNotFound, "NOT_FOUND", "Endpoint non trovato.", nil)
}
