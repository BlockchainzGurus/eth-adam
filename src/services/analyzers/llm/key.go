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
// TODO(track3): move to pkg/crypto (copy of sast-analyzer) after group agreement.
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

// loadEd25519PublicKey reads the SPKI PEM public key of another analyzer, written by deploy/scripts/setup.sh.
func loadEd25519PublicKey(path string) (ed25519.PublicKey, error) {
	// #nosec G304 G703 -- path comes from the operator variable SAST_PUBLIC_KEY_PATH
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("public key is not SPKI")
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("public key is not Ed25519")
	}
	return key, nil
}
