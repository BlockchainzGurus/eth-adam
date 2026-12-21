package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// loadEd25519PrivateKey reads the PKCS#8 PEM key written by deploy/scripts/setup.sh.
// TODO(track3): move to pkg/crypto (shared with dast-analyzer and llm-analyzer) after group agreement.
func loadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	// #nosec G304 G703 -- path comes from the operator variable SIGNING_KEY_PATH
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read signing key: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("signing key is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("signing key is not a PKCS#8 private key")
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("signing key is not Ed25519")
	}
	return key, nil
}
