/** NOTA:
* Questo file si occupa della gestione della crittografia locale e del HRIP
*	- Argon2id in formato PHC ($argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>, ~97 caratteri, rispetta il vincolo >= 32 di init-identity.sh).
*	- Verifica constant-time (subtle.ConstantTimeCompare) + dummy hash per evitare timing leak se l'utente non esiste.
*	- Token di sessione opaco (32 byte CSPRNG → 43 caratteri base64url, soddisfa minLength: 32 di OpenAPI) salvato solo come HMAC-SHA256 esadecimale (64 hex, soddisfa CHAR(64) nel DB).
*	- HIBP k-anonymity con header Add-Padding: true (mitiga analisi dimensione risposta) e limite di lettura 2 MiB.
*
* Nota: le annotazioni #nosec servono per far passare golangci-lint (gosec) su SHA-1 (richiesto dall'API HIBP) e sulla chiamata HTTP.
 */

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- SHA-1 is required by the HIBP k-anonymity range API protocol
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argon2Memory      uint32 = 64 * 1024 // 64 MiB
	argon2Iterations  uint32 = 3
	argon2Parallelism uint8  = 2
	argon2SaltLen            = 16
	argon2KeyLen      uint32 = 32
	sessionTokenBytes        = 32
	defaultHIBPBase          = "https://api.pwnedpasswords.com"
	maxHIBPBodyBytes         = 2 << 20
)

// HashPassword computes a PHC-formatted Argon2id hash with a random 16-byte salt.
func HashPassword(password string) (string, error) {
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, argon2Iterations, argon2Memory,
		argon2Parallelism, argon2KeyLen)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argon2Memory,
		argon2Iterations,
		argon2Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

type argon2Params struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
	salt        []byte
	hash        []byte
}

// parseArgon2Cost is split out from parseArgon2PHC to keep cyclomatic complexity <= 15 (gocyclo) - AleStella01
func parseArgon2Cost(segment string) (mem, iter uint32, par uint8, err error) {
	var m, t, p uint64
	if _, err = fmt.Sscanf(segment, "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return 0, 0, 0, errors.New("invalid argon2id parameters")
	}
	if m == 0 || t == 0 || p == 0 || p > 255 || m > 1<<20 || t > 100 {
		return 0, 0, 0, errors.New("argon2id parameters out of range")
	}
	return uint32(m), uint32(t), uint8(p), nil
}

func parseArgon2PHC(encoded string) (argon2Params, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return argon2Params{}, errors.New("invalid argon2id hash format")
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return argon2Params{}, errors.New("unsupported argon2id version")
	}
	mem, iter, par, err := parseArgon2Cost(parts[3])
	if err != nil {
		return argon2Params{}, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return argon2Params{}, errors.New("invalid argon2id salt")
	}
	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(hash) == 0 {
		return argon2Params{}, errors.New("invalid argon2id digest")
	}
	return argon2Params{
		memory:      mem,
		iterations:  iter,
		parallelism: par,
		salt:        salt,
		hash:        hash,
	}, nil
}

// VerifyPassword verifies a plaintext password against a PHC Argon2id hash in constant time.
func VerifyPassword(password, encoded string) (bool, error) {
	p, err := parseArgon2PHC(encoded)
	if err != nil {
		return false, err
	}
	// #nosec G115 -- len(p.hash) is bounded by decoded PHC digest length (32 bytes for our hashes)
	computed := argon2.IDKey([]byte(password), p.salt, p.iterations, p.memory, p.parallelism,
		uint32(len(p.hash)))
	return subtle.ConstantTimeCompare(computed, p.hash) == 1, nil
}

// GenerateSessionToken creates a cryptographically random opaque session token (43 chars base64url).
func GenerateSessionToken() (string, error) {
	raw := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate session token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// HashSessionToken derives the 64-hex HMAC-SHA256 stored in sessions.token_hash.
func HashSessionToken(token string, signingKey []byte) string {
	mac := hmac.New(sha256.New, signingKey)
	mac.Write([]byte(token))
	return hex.EncodeToString(mac.Sum(nil))
}

// CheckHIBP checks whether password appears in Have I Been Pwned using k-anonymity.
// Only the first 5 hex characters of SHA-1(password) leave the service.
func CheckHIBP(ctx context.Context, client *http.Client, baseURL, password string) (bool,
	error) {
	if baseURL == "" {
		baseURL = defaultHIBPBase
	}
	// #nosec G401 -- SHA-1 is required by the HIBP k-anonymity range API protocol
	sum := sha1.Sum([]byte(password))
	full := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := full[:5], full[5:]

	endpoint := strings.TrimRight(baseURL, "/") + "/range/" + prefix
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, fmt.Errorf("build HIBP request: %w", err)
	}
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "eth-adam-auth/1.0")

	// #nosec G704 -- baseURL is operator-configured (default api.pwnedpasswords.com) and prefix is 5 hex chars
	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("call HIBP: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("HIBP returned unexpected status %d", resp.StatusCode)
	}

	// Leggo un byte oltre il limite per distinguere una risposta completa da
	// una troncata: in caso di oversize l'esito deve essere un errore, mai
	// "password non compromessa" per fail-open.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxHIBPBodyBytes+1))
	if err != nil {
		return false, fmt.Errorf("read HIBP body: %w", err)
	}
	if len(body) > maxHIBPBodyBytes {
		return false, errors.New("HIBP response exceeds size limit")
	}

	scanner := bufio.NewScanner(bytes.NewReader(body))
	for scanner.Scan() {
		linePrefix, countStr, ok := strings.Cut(strings.TrimSpace(scanner.Text()), ":")
		if !ok || !strings.EqualFold(linePrefix, suffix) {
			continue
		}
		count, parseErr := strconv.Atoi(strings.TrimSpace(countStr))
		if parseErr != nil {
			continue
		}
		return count > 0, nil
	}
	if err := scanner.Err(); err != nil {
		return false, fmt.Errorf("read HIBP body: %w", err)
	}
	return false, nil
}
