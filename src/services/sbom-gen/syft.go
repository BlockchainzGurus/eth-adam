package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var semverRe = regexp.MustCompile(`\d+\.\d+\.\d+`)

// syftArgs scans only the copy, with the configuration of the image (never one found in the repository).
func syftArgs(config, src, commit string) []string {
	return []string{"scan", "dir:" + src, "--config", config, "--quiet", "--output", "cyclonedx-json@" + specVersion,
		"--source-name", sourceName, "--source-version", commit}
}

// syftBOM is the part of the Syft output this service uses.
type syftBOM struct {
	BomFormat string `json:"bomFormat"`
	Metadata  struct {
		Tools json.RawMessage `json:"tools"`
	} `json:"metadata"`
	Components []syftComponent `json:"components"`
}

type syftComponent struct {
	Type       string     `json:"type"`
	Group      string     `json:"group"`
	Name       string     `json:"name"`
	Version    string     `json:"version"`
	PURL       string     `json:"purl"`
	Properties []property `json:"properties"`
}

func (s *service) runSyft(ctx context.Context, dir, src, commit string) (syftBOM, error) {
	var bom syftBOM
	out, code, err := s.run(ctx, dir, "syft", syftArgs(s.syftConfig, src, commit)...)
	if err != nil {
		return bom, fmt.Errorf("syft: %w", err)
	}
	if code != 0 {
		return bom, fmt.Errorf("syft: exit code %d", code)
	}
	if err := json.Unmarshal(out, &bom); err != nil || bom.BomFormat != "CycloneDX" {
		return syftBOM{}, errors.New("syft: output is not a CycloneDX document")
	}
	return bom, nil
}

// engines asks the installed tools for their versions; the database date is part of the engine version.
func (s *service) engines(ctx context.Context) (string, error) {
	versions := make([]string, 0, 3)
	for _, tool := range []string{"syft", "trivy"} {
		out, code, err := s.run(ctx, s.workRoot, tool, "--version")
		if err != nil || code != 0 {
			return "", fmt.Errorf("%s --version failed (exit %d): %w", tool, code, err)
		}
		v := semverRe.FindString(string(out))
		if v == "" {
			return "", errors.New(tool + " --version: no version found")
		}
		versions = append(versions, tool+"-"+v)
	}
	versions = append(versions, "db-"+s.dbUpdatedAt.Format("20060102"))
	engine := strings.Join(versions, "+")
	if len(engine) > maxEngineVersionBytes {
		return "", fmt.Errorf("engineVersion %q exceeds %d bytes", engine, maxEngineVersionBytes)
	}
	return engine, nil
}
