package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"eth-adam/services/pkg/schema"
)

const (
	specVersion = "1.6"
	// sourceName replaces the temporary directory name, which would make the SBOM differ at every run.
	sourceName = "snapshot"
)

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type hashValue struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type component struct {
	BOMRef     string      `json:"bom-ref"`
	Type       string      `json:"type"`
	Group      string      `json:"group,omitempty"`
	Name       string      `json:"name"`
	Version    string      `json:"version,omitempty"`
	PURL       string      `json:"purl,omitempty"`
	Hashes     []hashValue `json:"hashes,omitempty"`
	Properties []property  `json:"properties,omitempty"`
}

type bomMetadata struct {
	Tools      json.RawMessage `json:"tools,omitempty"`
	Component  component       `json:"component"`
	Properties []property      `json:"properties,omitempty"`
}

// bom is the CycloneDX document published by the service. It has no serialNumber and no timestamp (both
// optional), so that the same snapshot and the same image give the same bytes and the same sbomHash.
type bom struct {
	Schema      string      `json:"$schema"`
	BOMFormat   string      `json:"bomFormat"`
	SpecVersion string      `json:"specVersion"`
	Version     int         `json:"version"`
	Metadata    bomMetadata `json:"metadata"`
	Components  []component `json:"components"`
}

var pypiSeparators = regexp.MustCompile(`[-_.]+`)

// pypiName is the normalised form of a Python distribution name (PEP 503).
func pypiName(name string) string { return pypiSeparators.ReplaceAllString(strings.ToLower(name), "-") }

// purlKey compares package URLs: no qualifiers, decoded "@" of npm scopes, normalised Python names.
func purlKey(purl string) string {
	purl, _, _ = strings.Cut(purl, "?")
	purl, _, _ = strings.Cut(purl, "#")
	purl = strings.ReplaceAll(purl, "%40", "@")
	if rest, ok := strings.CutPrefix(purl, "pkg:pypi/"); ok {
		name, version, _ := strings.Cut(rest, "@")
		return "pkg:pypi/" + pypiName(name) + "@" + version
	}
	return purl
}

// purl builds the package URL of a dependency found by the pre-flight.
func (p pin) purl() string {
	name := p.name
	switch p.ecosystem {
	case ecosystemPyPI:
		name = pypiName(name)
	case ecosystemNPM:
		name = strings.Replace(name, "@", "%40", 1)
	}
	return "pkg:" + p.ecosystem + "/" + name + "@" + p.version
}

// buildBOM merges what Syft found with the pinned dependencies of the pre-flight that Syft does not read,
// binds the document to commit and sourceDigest (MC-CLU-SBOM-02) and returns its canonical bytes.
func buildBOM(found syftBOM, pre preflightResult, matches []schema.VendoredMatch, req snapshotRequest) (bom, []byte, error) {
	set := make(map[string]component)
	locations := make(map[string]map[string]bool)
	add := func(c component, location string) {
		key := purlKey(c.PURL)
		if c.PURL == "" {
			key = c.Name + "@" + c.Version
		}
		if _, ok := set[key]; !ok {
			c.BOMRef = key
			set[key] = c
			locations[key] = map[string]bool{}
		}
		if location != "" {
			locations[key][location] = true
		}
	}
	for _, c := range found.Components {
		if c.Type == "file" {
			continue
		}
		out := component{Type: c.Type, Group: c.Group, Name: c.Name, Version: c.Version, PURL: c.PURL}
		for _, p := range c.Properties {
			if strings.HasPrefix(p.Name, "syft:location:") && strings.HasSuffix(p.Name, ":path") {
				add(out, strings.TrimPrefix(p.Value, "/"))
			}
		}
		add(out, "")
	}
	for _, p := range pre.pins {
		add(component{Type: "library", Name: p.name, Version: p.version, PURL: p.purl()}, p.manifest)
	}

	doc := bom{
		Schema: "http://cyclonedx.org/schema/bom-" + specVersion + ".schema.json", BOMFormat: "CycloneDX",
		SpecVersion: specVersion, Version: 1,
		Metadata: bomMetadata{
			Tools: found.Metadata.Tools,
			Component: component{BOMRef: sourceName, Type: "application", Name: sourceName, Version: req.CommitSHA,
				Hashes: []hashValue{{Alg: "SHA-256", Content: req.SourceDigestSHA256}}},
			Properties: metadataProperties(pre, matches),
		},
		Components: []component{},
	}
	for _, key := range slices.Sorted(maps.Keys(set)) {
		c := set[key]
		for _, location := range slices.Sorted(maps.Keys(locations[key])) {
			c.Properties = append(c.Properties, property{Name: "eth-adam:location", Value: location})
		}
		doc.Components = append(doc.Components, c)
	}
	raw, err := json.Marshal(doc) // struct order is fixed and every slice above is sorted
	if err != nil {
		return bom{}, nil, fmt.Errorf("encode sbom: %w", err)
	}
	if len(raw) > maxSBOMBytes {
		return bom{}, nil, fmt.Errorf("sbom exceeds %d bytes", maxSBOMBytes)
	}
	return doc, raw, nil
}

func metadataProperties(pre preflightResult, matches []schema.VendoredMatch) []property {
	manifests := "none"
	if len(pre.manifests) > 0 {
		manifests = strings.Join(pre.manifests, ",")
	}
	props := []property{{Name: "eth-adam:dependency-manifests", Value: manifests}}
	for _, m := range matches {
		props = append(props, property{Name: "eth-adam:vendored-code", Value: m.FilePath + " " + m.MatchedLibrary + " " + m.FileSHA256})
	}
	return props
}
