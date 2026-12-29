package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"eth-adam/services/pkg/schema"
)

func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func encodeCOSEEC2P256(t *testing.T, pub *ecdsa.PublicKey) []byte {
	t.Helper()
	encoded, err := pub.Bytes()
	if err != nil || len(encoded) != 65 || encoded[0] != 4 {
		t.Fatalf("encode P-256 public key: %v", err)
	}
	x := encoded[1:33]
	y := encoded[33:65]
	// Minimal CBOR map: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
	var buf bytes.Buffer
	buf.Write([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20})
	buf.Write(x)
	buf.Write([]byte{0x22, 0x58, 0x20})
	buf.Write(y)
	return buf.Bytes()
}

func buildAttestationObject(t *testing.T, rpID string, credID []byte, pub *ecdsa.PublicKey, signCount uint32) []byte {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	aaguid := make([]byte, 16)
	coseKey := encodeCOSEEC2P256(t, pub)

	var authData bytes.Buffer
	authData.Write(rpHash[:])
	// Flags: UP (0x01) | UV (0x04) | AT (0x40)
	authData.WriteByte(0x45)
	_ = binary.Write(&authData, binary.BigEndian, signCount)
	authData.Write(aaguid)
	// #nosec G115 -- test credID is 16 bytes
	_ = binary.Write(&authData, binary.BigEndian, uint16(len(credID)))
	authData.Write(credID)
	authData.Write(coseKey)

	// Minimal CBOR map: {"fmt": "none", "attStmt": {}, "authData": bstr(authData)}
	ad := authData.Bytes()
	var obj bytes.Buffer
	obj.WriteByte(0xa3)
	obj.Write([]byte{0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e'})
	obj.Write([]byte{0x67, 'a', 't', 't', 'S', 't', 'm', 't', 0xa0})
	obj.Write([]byte{0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a'})
	if len(ad) < 256 {
		obj.Write([]byte{0x58, byte(len(ad))})
	} else {
		obj.WriteByte(0x59)
		// #nosec G115 -- authData is bounded by key size (< 1 KiB)
		_ = binary.Write(&obj, binary.BigEndian, uint16(len(ad)))
	}
	obj.Write(ad)
	return obj.Bytes()
}

func buildAssertionAuthData(rpID string, flags byte, signCount uint32) []byte {
	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	_ = binary.Write(&authData, binary.BigEndian, signCount)
	return authData.Bytes()
}

func signAssertion(t *testing.T, priv *ecdsa.PrivateKey, authData, clientDataJSON []byte) []byte {
	t.Helper()
	cdHash := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte(nil), authData...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}
	return sig
}

func TestCeremonyStoreOneTimeAndTTL(t *testing.T) {
	now := time.Date(2026, 12, 21, 19, 0, 0, 0, time.UTC)
	cs := newCeremonyStore(func() time.Time { return now })

	id, err := cs.put(pendingCeremony{kind: "register", userID: "u1", session: webauthn.SessionData{Challenge: "abc"}})
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	if _, ok := cs.take(id, "login"); ok {
		t.Fatal("expected kind mismatch rejection")
	}
	// Previous mismatched take consumed the entry (single-use anti-replay).
	if _, ok := cs.take(id, "register"); ok {
		t.Fatal("expected consumed entry to be unavailable")
	}

	expID, err := cs.put(pendingCeremony{kind: "login", session: webauthn.SessionData{Challenge: "xyz"}})
	if err != nil {
		t.Fatalf("put expiring: %v", err)
	}
	now = now.Add(ceremonyTTL + time.Second)
	if _, ok := cs.take(expID, "login"); ok {
		t.Fatal("expected expired ceremony rejection")
	}
}

func TestWebAuthnRegisterAndStepUpLoginFlow(t *testing.T) {
	store := newFakeAuthStore()
	srv := newTestAuthServer(t, store, "", false)
	mux := srv.routes()
	ipHash := strings.Repeat("b", 64)

	user, err := store.CreateUser(context.Background(), "ale", "ale@example.org", "unused-hash-at-least-32-bytes-long", schema.RoleDeveloper)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	sessToken, err := GenerateSessionToken()
	if err != nil {
		t.Fatalf("GenerateSessionToken: %v", err)
	}
	if err := store.CreateSession(context.Background(), HashSessionToken(sessToken, srv.signingKey), user.UserID, user.Role, schema.AAL1, srv.now().Add(15*time.Minute)); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// 1. Register begin (must require userVerification: required).
	rrBegin := postJSON(t, mux, "/v1/auth/webauthn/register/begin", map[string]any{
		"userId": user.UserID,
		"label":  "Mac Touch ID",
	})
	if rrBegin.Code != http.StatusOK {
		t.Fatalf("register/begin status=%d body=%s", rrBegin.Code, rrBegin.Body.String())
	}
	var regBegin struct {
		CeremonyID string                      `json:"ceremonyId"`
		Options    protocol.CredentialCreation `json:"options"`
	}
	if err := json.Unmarshal(rrBegin.Body.Bytes(), &regBegin); err != nil {
		t.Fatalf("decode register/begin: %v", err)
	}
	if regBegin.Options.Response.AuthenticatorSelection.UserVerification != protocol.VerificationRequired {
		t.Fatalf("expected userVerification=required")
	}

	// 2. Register finish with synthetic ES256 credential.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	credID := []byte("0123456789abcdef")
	clientDataReg, err := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": regBegin.Options.Response.Challenge,
		"origin":    defaultWebOrigin,
	})
	if err != nil {
		t.Fatalf("marshal clientDataReg: %v", err)
	}
	attObj := buildAttestationObject(t, "localhost", credID, &priv.PublicKey, 1)

	rrFinish := postJSON(t, mux, "/v1/auth/webauthn/register/finish", map[string]any{
		"userId":       user.UserID,
		"sessionToken": sessToken,
		"ceremonyId":   regBegin.CeremonyID,
		"clientIpHash": ipHash,
		"credential": map[string]any{
			"id":    b64url(credID),
			"rawId": b64url(credID),
			"type":  "public-key",
			"response": map[string]any{
				"clientDataJSON":    b64url(clientDataReg),
				"attestationObject": b64url(attObj),
			},
		},
	})
	if rrFinish.Code != http.StatusOK {
		t.Fatalf("register/finish status=%d body=%s", rrFinish.Code, rrFinish.Body.String())
	}
	var regResp verifySessionResponse
	if err := json.Unmarshal(rrFinish.Body.Bytes(), &regResp); err != nil {
		t.Fatalf("decode register/finish: %v", err)
	}
	if !regResp.Valid || regResp.AAL != schema.AAL2 || !regResp.HasPasskey {
		t.Fatalf("unexpected register/finish response: %+v", regResp)
	}

	// 3. Replaying the same register ceremony must fail.
	rrReplay := postJSON(t, mux, "/v1/auth/webauthn/register/finish", map[string]any{
		"userId":       user.UserID,
		"sessionToken": sessToken,
		"ceremonyId":   regBegin.CeremonyID,
		"clientIpHash": ipHash,
		"credential":   map[string]any{"id": b64url(credID)},
	})
	if rrReplay.Code != http.StatusBadRequest {
		t.Fatalf("replayed register/finish status=%d want=400", rrReplay.Code)
	}

	// 4. Step-up login begin + finish on a fresh AAL1 session.
	stepUpToken, err := GenerateSessionToken()
	if err != nil {
		t.Fatalf("GenerateSessionToken step-up: %v", err)
	}
	if err := store.CreateSession(context.Background(), HashSessionToken(stepUpToken, srv.signingKey), user.UserID, user.Role, schema.AAL1, srv.now().Add(15*time.Minute)); err != nil {
		t.Fatalf("CreateSession step-up: %v", err)
	}

	rrLoginBegin := postJSON(t, mux, "/v1/auth/webauthn/login/begin", map[string]any{
		"sessionToken": stepUpToken,
	})
	if rrLoginBegin.Code != http.StatusOK {
		t.Fatalf("login/begin status=%d body=%s", rrLoginBegin.Code, rrLoginBegin.Body.String())
	}
	var loginBegin struct {
		CeremonyID string                       `json:"ceremonyId"`
		Options    protocol.CredentialAssertion `json:"options"`
	}
	if err := json.Unmarshal(rrLoginBegin.Body.Bytes(), &loginBegin); err != nil {
		t.Fatalf("decode login/begin: %v", err)
	}

	clientDataLogin, err := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": loginBegin.Options.Response.Challenge,
		"origin":    defaultWebOrigin,
	})
	if err != nil {
		t.Fatalf("marshal clientDataLogin: %v", err)
	}
	authDataLogin := buildAssertionAuthData("localhost", 0x05, 2)
	sig := signAssertion(t, priv, authDataLogin, clientDataLogin)

	rrLoginFinish := postJSON(t, mux, "/v1/auth/webauthn/login/finish", map[string]any{
		"ceremonyId":   loginBegin.CeremonyID,
		"sessionToken": stepUpToken,
		"clientIpHash": ipHash,
		"credential": map[string]any{
			"id":    b64url(credID),
			"rawId": b64url(credID),
			"type":  "public-key",
			"response": map[string]any{
				"clientDataJSON":    b64url(clientDataLogin),
				"authenticatorData": b64url(authDataLogin),
				"signature":         b64url(sig),
				"userHandle":        b64url([]byte(user.UserID)),
			},
		},
	})
	if rrLoginFinish.Code != http.StatusOK {
		t.Fatalf("login/finish status=%d body=%s", rrLoginFinish.Code, rrLoginFinish.Body.String())
	}
	var loginResp loginResponse
	if err := json.Unmarshal(rrLoginFinish.Body.Bytes(), &loginResp); err != nil {
		t.Fatalf("decode login/finish: %v", err)
	}
	if loginResp.SessionToken != stepUpToken || loginResp.User.AAL != schema.AAL2 {
		t.Fatalf("expected in-place step-up to AAL2, got %+v", loginResp)
	}
	if store.creds[user.UserID][0].Authenticator.SignCount != 2 {
		t.Fatalf("expected sign_count=2, got %d", store.creds[user.UserID][0].Authenticator.SignCount)
	}

	// La stessa sessione elevata deve essere nuovamente verificabile come
	// AAL2 con passkey, non solo nel corpo della risposta di login.
	rrVerify := postJSON(t, mux, "/v1/auth/verify-session", map[string]any{
		"sessionToken": stepUpToken,
	})
	if rrVerify.Code != http.StatusOK {
		t.Fatalf("verify-session after step-up status=%d body=%s", rrVerify.Code, rrVerify.Body.String())
	}
	var verifyResp verifySessionResponse
	if err := json.Unmarshal(rrVerify.Body.Bytes(), &verifyResp); err != nil {
		t.Fatalf("decode verify-session after step-up: %v", err)
	}
	if !verifyResp.Valid || verifyResp.AAL != schema.AAL2 || !verifyResp.HasPasskey {
		t.Fatalf("unexpected AAL2 verify response: %+v", verifyResp)
	}
}

// TestValidateAAL2Credential verifica che nil e credential senza UV siano
// respinti, mentre una credential con user verification è accettata.
func TestValidateAAL2Credential(t *testing.T) {
	if err := validateAAL2Credential(nil); err == nil {
		t.Fatal("expected nil credential to be rejected")
	}
	if err := validateAAL2Credential(&webauthn.Credential{}); err == nil {
		t.Fatal("expected credential without user verification to be rejected")
	}
	cred := &webauthn.Credential{Flags: webauthn.CredentialFlags{UserVerified: true}}
	if err := validateAAL2Credential(cred); err != nil {
		t.Fatalf("expected user-verified credential to be accepted: %v", err)
	}
}
