package crypto

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

func readPEMBlock(path string) (*pem.Block, error) {
	// #nosec G304 G703 -- callers build the path from operator variables and fixed file names
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key %s: %w", filepath.Base(path), err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("decode PEM %s: no PEM block found", filepath.Base(path))
	}
	return block, nil
}

// LoadEd25519PrivateKey reads a PKCS#8 PEM private key, as written by deploy/scripts/setup.sh.
func LoadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	block, err := readPEMBlock(path)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("private key %s is not a PKCS#8 private key", filepath.Base(path))
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key %s is not a valid Ed25519 key", filepath.Base(path))
	}
	return key, nil
}

// LoadEd25519PublicKey reads an SPKI PEM public key, as written by deploy/scripts/setup.sh.
func LoadEd25519PublicKey(path string) (ed25519.PublicKey, error) {
	block, err := readPEMBlock(path)
	if err != nil {
		return nil, err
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
