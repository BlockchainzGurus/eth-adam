package main

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	defaultServiceAddr     = ":8443"
	defaultBundleAddr      = ":8444"
	defaultZKProverURL     = "https://zk-prover:8443"
	defaultMonitorURL      = "https://monitor:8443"
	defaultCertValidDays   = 90
	maxCertValidityDays    = 90
	defaultConfirmationTTL = 15 * time.Minute
	defaultAnalysisTimeout = 300 * time.Second
	defaultDBMaxConns      = 10
)

type oracleConfig struct {
	ServiceAddr     string
	BundleAddr      string
	DatabaseURL     string
	ZKProverURL     string
	MonitorURL      string
	KeysDir         string
	CertValidity    time.Duration
	ConfirmationTTL time.Duration
	AnalysisTimeout time.Duration
	DBMaxConns      int
}

func envOrDefault(getenv func(string) string, key, fallback string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return fallback
}

func parseDatabaseURL(raw string) (string, error) {
	dsn := strings.TrimSpace(raw)
	if dsn == "" {
		return "", errors.New("DATABASE_URL must be set")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return "", fmt.Errorf("invalid DATABASE_URL: %w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return "", errors.New("DATABASE_URL must use postgres:// or postgresql:// scheme")
	}
	if u.Host == "" {
		return "", errors.New("DATABASE_URL must include a host")
	}
	if _, err := pgx.ParseConfig(dsn); err != nil {
		return "", fmt.Errorf("parse DATABASE_URL: %w", err)
	}
	return dsn, nil
}

func parseServiceURL(name, raw string, requireHTTPS bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid %s: %w", name, err)
	}
	if requireHTTPS && u.Scheme != "https" {
		return "", fmt.Errorf("%s must use https:// when mTLS is enabled", name)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%s must use http:// or https://", name)
	}
	if u.Host == "" {
		return "", fmt.Errorf("%s must include a host", name)
	}
	if u.User != nil {
		return "", fmt.Errorf("%s must not include embedded credentials", name)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func parseCertValidityDays(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultCertValidDays * 24 * time.Hour, nil
	}
	days, err := strconv.Atoi(trimmed)
	if err != nil || days < 1 || days > maxCertValidityDays {
		return 0, fmt.Errorf("CERT_VALIDITY_DAYS must be an integer between 1 and %d", maxCertValidityDays)
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

func parsePositiveDuration(name, raw string, fallback time.Duration) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", name)
	}
	return d, nil
}

func loadOracleConfigFrom(useMTLS bool, getenv func(string) string) (oracleConfig, error) {
	dbURL, err := parseDatabaseURL(getenv("DATABASE_URL"))
	if err != nil {
		return oracleConfig{}, err
	}
	zkURL, err := parseServiceURL("ZK_PROVER_URL", envOrDefault(getenv, "ZK_PROVER_URL", defaultZKProverURL), useMTLS)
	if err != nil {
		return oracleConfig{}, err
	}
	monitorURL, err := parseServiceURL("MONITOR_URL", envOrDefault(getenv, "MONITOR_URL", defaultMonitorURL), useMTLS)
	if err != nil {
		return oracleConfig{}, err
	}
	keysDir := strings.TrimSpace(getenv("KEYS_DIR"))
	if useMTLS && keysDir == "" {
		return oracleConfig{}, errors.New("KEYS_DIR must be set when mTLS is enabled")
	}
	if keysDir != "" {
		keysDir = filepath.Clean(keysDir)
	}
	certValidity, err := parseCertValidityDays(getenv("CERT_VALIDITY_DAYS"))
	if err != nil {
		return oracleConfig{}, err
	}
	confirmTTL, err := parsePositiveDuration("CONFIRMATION_TTL", getenv("CONFIRMATION_TTL"), defaultConfirmationTTL)
	if err != nil {
		return oracleConfig{}, err
	}
	analysisTimeout, err := parsePositiveDuration("MONITOR_ANALYSIS_TIMEOUT", getenv("MONITOR_ANALYSIS_TIMEOUT"), defaultAnalysisTimeout)
	if err != nil {
		return oracleConfig{}, err
	}

	return oracleConfig{
		ServiceAddr:     envOrDefault(getenv, "SERVICE_ADDR", defaultServiceAddr),
		BundleAddr:      envOrDefault(getenv, "ORACLE_BUNDLE_TLS12_ADDR", defaultBundleAddr),
		DatabaseURL:     dbURL,
		ZKProverURL:     zkURL,
		MonitorURL:      monitorURL,
		KeysDir:         keysDir,
		CertValidity:    certValidity,
		ConfirmationTTL: confirmTTL,
		AnalysisTimeout: analysisTimeout,
		DBMaxConns:      defaultDBMaxConns,
	}, nil
}

func loadOracleConfig(useMTLS bool) (oracleConfig, error) {
	return loadOracleConfigFrom(useMTLS, os.Getenv)
}
