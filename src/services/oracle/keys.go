package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"eth-adam/services/pkg/schema"
)

var requiredAttestationKinds = []schema.AnalyzerKind{
	schema.AnalyzerSAST,
	schema.AnalyzerDAST,
	schema.AnalyzerLLM,
}

var analyzerPublicKeyFiles = map[schema.AnalyzerKind]string{
	schema.AnalyzerSAST: "sast.pub",
	schema.AnalyzerDAST: "dast.pub",
	schema.AnalyzerLLM:  "llm.pub",
}

func loadEd25519PublicKey(path string) (ed25519.PublicKey, error) {
	//nolint:gosec // G304,G703: path built from operator KEYS_DIR and fixed filename allowlist.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key %s: %w", filepath.Base(path), err)
	}

	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("decode PEM %s: no PEM block found", filepath.Base(path))
	}

	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key %s: %w", filepath.Base(path), err)
	}

	pub, ok := parsed.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key %s is not a valid Ed25519 key", filepath.Base(path))
	}
	return pub, nil
}

func loadAnalyzerPublicKeys(keysDir string) (map[schema.AnalyzerKind]ed25519.PublicKey, error) {
	cleanDir := strings.TrimSpace(keysDir)
	if cleanDir == "" {
		return nil, errors.New("KEYS_DIR must be set")
	}
	cleanDir = filepath.Clean(cleanDir)

	pubKeys := make(map[schema.AnalyzerKind]ed25519.PublicKey, len(requiredAttestationKinds))
	for _, kind := range requiredAttestationKinds {
		filename := analyzerPublicKeyFiles[kind]
		pub, err := loadEd25519PublicKey(filepath.Join(cleanDir, filename))
		if err != nil {
			return nil, fmt.Errorf("load %s key: %w", kind, err)
		}
		pubKeys[kind] = pub
	}
	return pubKeys, nil
}
