package main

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

	"eth-adam/services/pkg/schema"
)

func writePublicKeyPEM(t *testing.T, dir, filename string, pub any) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key %s: %v", filename, err)
	}
	data := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	})
	if err := os.WriteFile(filepath.Join(dir, filename), data, 0o600); err != nil {
		t.Fatalf("write %s: %v", filename, err)
	}
}

func TestLoadAnalyzerPublicKeysSuccess(t *testing.T) {
	dir := t.TempDir()
	want := make(map[schema.AnalyzerKind]ed25519.PublicKey, len(requiredAnalyzers))

	for _, kind := range requiredAnalyzers {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate %s key: %v", kind, err)
		}
		want[kind] = pub
		writePublicKeyPEM(t, dir, analyzerPublicKeyFiles[kind], pub)
	}

	got, err := loadAnalyzerPublicKeys(dir)
	if err != nil {
		t.Fatalf("expected keys to load, got error: %v", err)
	}
	for _, kind := range requiredAnalyzers {
		if !got[kind].Equal(want[kind]) {
			t.Fatalf("loaded key mismatch for %s", kind)
		}
	}
}

func TestLoadAnalyzerPublicKeysFailClosed(t *testing.T) {
	t.Run("empty dir", func(t *testing.T) {
		if _, err := loadAnalyzerPublicKeys("   "); err == nil {
			t.Fatal("expected error for empty KEYS_DIR")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		dir := t.TempDir()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		writePublicKeyPEM(t, dir, "sast.pub", pub)
		if _, err := loadAnalyzerPublicKeys(dir); err == nil {
			t.Fatal("expected error when dast.pub and llm.pub are missing")
		}
	})

	t.Run("invalid PEM", func(t *testing.T) {
		dir := t.TempDir()
		for _, kind := range requiredAnalyzers {
			path := filepath.Join(dir, analyzerPublicKeyFiles[kind])
			if err := os.WriteFile(path, []byte("not-a-pem"), 0o600); err != nil {
				t.Fatalf("write invalid pem: %v", err)
			}
		}
		if _, err := loadAnalyzerPublicKeys(dir); err == nil {
			t.Fatal("expected error for invalid PEM")
		}
	})

	t.Run("non-ed25519 key rejected", func(t *testing.T) {
		dir := t.TempDir()
		ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate ecdsa key: %v", err)
		}
		for _, kind := range requiredAnalyzers {
			writePublicKeyPEM(t, dir, analyzerPublicKeyFiles[kind], &ecdsaKey.PublicKey)
		}
		if _, err := loadAnalyzerPublicKeys(dir); err == nil {
			t.Fatal("expected error for non-Ed25519 public key")
		}
	})
}
