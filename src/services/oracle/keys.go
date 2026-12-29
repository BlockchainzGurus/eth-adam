package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

var requiredAttestationKinds = []schema.AnalyzerKind{
	schema.AnalyzerSAST,
	schema.AnalyzerDAST,
	schema.AnalyzerLLM,
	schema.AnalyzerSBOM,
}

var analyzerPublicKeyFiles = map[schema.AnalyzerKind]string{
	schema.AnalyzerSAST: "sast.pub",
	schema.AnalyzerDAST: "dast.pub",
	schema.AnalyzerLLM:  "llm.pub",
	schema.AnalyzerSBOM: "sbom.pub",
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
		pub, err := crypto.LoadEd25519PublicKey(filepath.Join(cleanDir, filename))
		if err != nil {
			return nil, fmt.Errorf("load %s key: %w", kind, err)
		}
		pubKeys[kind] = pub
	}
	return pubKeys, nil
}
