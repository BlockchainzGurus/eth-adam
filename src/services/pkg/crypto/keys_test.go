package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func writeKeyFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func privatePEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func publicPEM(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func TestLoadEd25519Keys(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	gotKey, err := LoadEd25519PrivateKey(writeKeyFile(t, "sast.key", privatePEM(t, key)))
	if err != nil || !gotKey.Equal(key) {
		t.Fatalf("private key: %v", err)
	}
	gotPub, err := LoadEd25519PublicKey(writeKeyFile(t, "sast.pub", publicPEM(t, pub)))
	if err != nil || !gotPub.Equal(pub) {
		t.Fatalf("public key: %v", err)
	}
}

func TestLoadEd25519KeysFailClosed(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	garbage := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("nope")})

	private := map[string][]byte{
		"not PEM":          []byte("nope"),
		"not PKCS#8":       garbage,
		"not Ed25519":      privatePEM(t, other),
		"a public key":     publicPEM(t, pub),
		"an empty file":    {},
		"a truncated file": privatePEM(t, key)[:40],
	}
	for name, data := range private {
		if got, err := LoadEd25519PrivateKey(writeKeyFile(t, "bad.key", data)); err == nil || got != nil {
			t.Errorf("private key from %s: accepted", name)
		}
	}
	public := map[string][]byte{
		"not PEM":       []byte("nope"),
		"not SPKI":      garbage,
		"not Ed25519":   publicPEM(t, &other.PublicKey),
		"a private key": privatePEM(t, key),
		"an empty file": {},
	}
	for name, data := range public {
		if got, err := LoadEd25519PublicKey(writeKeyFile(t, "bad.pub", data)); err == nil || got != nil {
			t.Errorf("public key from %s: accepted", name)
		}
	}
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := LoadEd25519PrivateKey(missing); err == nil {
		t.Error("missing private key accepted")
	}
	if _, err := LoadEd25519PublicKey(missing); err == nil {
		t.Error("missing public key accepted")
	}
}
