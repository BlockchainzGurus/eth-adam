package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"eth-adam/services/pkg/crypto"
	"eth-adam/services/pkg/schema"
)

func setupMonitorFixture(t *testing.T) (schema.MonitorEnforceRequest, map[schema.AnalyzerKind]ed25519.PublicKey, time.Time) {
	t.Helper()
	now := time.Now().UTC()
	digest := crypto.SHA256Hex([]byte("canonical-repo-tar"))
	sbomHash := crypto.SHA256Hex([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6"}`))
	commit := "0123456789abcdef0123456789abcdef01234567"

	job := schema.AnalysisJob{
		JobID:              "job-001",
		CanonicalRepoURL:   "https://github.com/univpm/demo",
		Owner:              "univpm",
		Repo:               "demo",
		CommitSHA:          commit,
		SourceDigestSHA256: digest,
		State:              schema.StateMonitorCheck,
		CreatedAt:          now.Add(-30 * time.Second),
		ExpiresAt:          now.Add(24 * time.Hour),
	}

	pubKeys := make(map[schema.AnalyzerKind]ed25519.PublicKey, 4)
	atts := make([]schema.AnalyzerAttestation, 0, 4)
	summaries := make([]schema.AnalyzerSummary, 0, 4)

	for _, kind := range requiredAnalyzers {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("keygen %s: %v", kind, err)
		}
		pubKeys[kind] = pub
		reportHash := crypto.SHA256Hex([]byte(kind))
		if kind == schema.AnalyzerSBOM {
			reportHash = sbomHash
		}
		engineVersion := "1.0.0"
		rulesetHash := crypto.SHA256Hex([]byte("ruleset-" + kind))
		signed, err := crypto.SignAttestation(schema.AnalyzerAttestation{
			JobID:            job.JobID,
			Kind:             kind,
			EngineVersion:    engineVersion,
			RulesetHash:      rulesetHash,
			CommitSHA:        commit,
			SourceDigest:     digest,
			Verdict:          schema.VerdictPass,
			ReportHashSHA256: reportHash,
			IssuedAt:         now,
		}, priv)
		if err != nil {
			t.Fatalf("sign %s: %v", kind, err)
		}
		atts = append(atts, signed)
		summaries = append(summaries, schema.AnalyzerSummary{
			Kind:             kind,
			EngineVersion:    engineVersion,
			RulesetHash:      rulesetHash,
			Verdict:          schema.VerdictPass,
			ReportHashSHA256: reportHash,
			IssuedAt:         now,
		})
	}

	certDoc := schema.CertificateDocument{
		SchemaVersion:      "1.0",
		JobID:              job.JobID,
		CanonicalRepoURL:   job.CanonicalRepoURL,
		Owner:              job.Owner,
		Repo:               job.Repo,
		CommitSHA:          commit,
		SourceDigestSHA256: digest,
		SBOMHashSHA256:     sbomHash,
		SBOMVerdict:        schema.VerdictPass,
		OverallVerdict:     schema.VerdictPass,
		Analyzers:          summaries,
		IssuedAt:           now,
		ExpiresAt:          job.ExpiresAt,
	}
	certRaw, err := json.Marshal(certDoc)
	if err != nil {
		t.Fatalf("marshal certDoc: %v", err)
	}

	req := schema.MonitorEnforceRequest{
		Job:            job,
		CertHashSHA256: crypto.SHA256Hex(certRaw),
		SBOMHashSHA256: sbomHash,
		SBOMVerdict:    schema.VerdictPass,
		CertRawJSON:    certRaw,
		Attestations:   atts,
		Proof: schema.ProofArtifact{
			Mode:         "mock",
			ProofBytes:   []byte("proof"),
			PublicInputs: []byte("inputs"),
			ValidLocally: true,
		},
	}
	return req, pubKeys, now
}

func resignCertDoc(t *testing.T, req *schema.MonitorEnforceRequest, doc schema.CertificateDocument) {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal certDoc: %v", err)
	}
	req.CertRawJSON = raw
	req.CertHashSHA256 = crypto.SHA256Hex(raw)
}

func resignAnalyzerIssuedAt(
	t *testing.T,
	req *schema.MonitorEnforceRequest,
	pubKeys map[schema.AnalyzerKind]ed25519.PublicKey,
	idx int,
	issuedAt time.Time,
) {
	t.Helper()
	att := req.Attestations[idx]
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen %s: %v", att.Kind, err)
	}
	pubKeys[att.Kind] = pub
	att.IssuedAt = issuedAt
	signed, err := crypto.SignAttestation(att, priv)
	if err != nil {
		t.Fatalf("resign %s: %v", att.Kind, err)
	}
	req.Attestations[idx] = signed

	var doc schema.CertificateDocument
	if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
		t.Fatalf("unmarshal certDoc: %v", err)
	}
	doc.Analyzers[idx].IssuedAt = issuedAt
	resignCertDoc(t, req, doc)
}

func TestEnforceSafetyAcceptsValidBundle(t *testing.T) {
	req, pubKeys, now := setupMonitorFixture(t)
	if err := EnforceSafety(req, pubKeys, now); err != nil {
		t.Fatalf("expected safety check to pass, got: %v", err)
	}
}

func TestEnforceSafetyBlocksViolations(t *testing.T) {
	t.Run("missing analyzer", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		req.Attestations = req.Attestations[:3]
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on missing analyzer")
		}
	})

	t.Run("fail verdict", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		req.Attestations[1].Verdict = schema.VerdictFail
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on FAIL verdict")
		}
	})

	t.Run("sast fail cannot be overridden by llm pass", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		sastPub, sastPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("keygen sast override: %v", err)
		}
		pubKeys[schema.AnalyzerSAST] = sastPub
		signedFail, err := crypto.SignAttestation(schema.AnalyzerAttestation{
			JobID:            req.Job.JobID,
			Kind:             schema.AnalyzerSAST,
			EngineVersion:    "1.0.0",
			RulesetHash:      crypto.SHA256Hex([]byte("ruleset-SAST")),
			CommitSHA:        req.Job.CommitSHA,
			SourceDigest:     req.Job.SourceDigestSHA256,
			Verdict:          schema.VerdictFail,
			ReportHashSHA256: crypto.SHA256Hex([]byte("sast-fail-report")),
			IssuedAt:         now,
		}, sastPriv)
		if err != nil {
			t.Fatalf("sign sast fail: %v", err)
		}
		req.Attestations[0] = signedFail
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation when SAST fails even if DAST and LLM are signed PASS")
		}
	})

	t.Run("tampered certRawJson vs certHash", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		req.CertRawJSON = append(req.CertRawJSON, ' ')
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on certRawJson digest mismatch")
		}
	})

	t.Run("mismatched sbomHash vs CertificateDocument", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		req.SBOMHashSHA256 = crypto.SHA256Hex([]byte("different-sbom"))
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on sbomHash mismatch")
		}
	})

	t.Run("sbom replaced everywhere but in the signed attestation", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		req.SBOMHashSHA256 = crypto.SHA256Hex([]byte("different-sbom"))
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.SBOMHashSHA256 = req.SBOMHashSHA256
		resignCertDoc(t, &req, doc)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on an SBOM that sbom-gen did not sign")
		}
	})

	t.Run("invalid zk proof", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		req.Proof.ValidLocally = false
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on invalid ZK proof")
		}
	})

	t.Run("request sbom verdict fail", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		req.SBOMVerdict = schema.VerdictFail
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on non-PASS req.SBOMVerdict")
		}
	})

	t.Run("document sbom verdict fail", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.SBOMVerdict = schema.VerdictFail
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("marshal certDoc: %v", err)
		}
		req.CertRawJSON = raw
		req.CertHashSHA256 = crypto.SHA256Hex(raw)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on non-PASS doc.SBOMVerdict")
		}
	})

	t.Run("expiresAt not after issuedAt", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.ExpiresAt = doc.IssuedAt
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("marshal certDoc: %v", err)
		}
		req.CertRawJSON = raw
		req.CertHashSHA256 = crypto.SHA256Hex(raw)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation when expiresAt <= issuedAt")
		}
	})

	t.Run("validity exceeds 90 days", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.ExpiresAt = doc.IssuedAt.Add(90*24*time.Hour + time.Second)
		resignCertDoc(t, &req, doc)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation when validity exceeds 90 days")
		}
	})

	t.Run("split-brain expiresAt between certificate document and job", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.ExpiresAt = now.Add(10 * 24 * time.Hour)
		req.Job.ExpiresAt = now.Add(80 * 24 * time.Hour)
		resignCertDoc(t, &req, doc)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on expiresAt split-brain")
		}
	})

	t.Run("job expiresAt exceeds 90 days from now", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.IssuedAt = now.Add(10 * time.Minute)
		doc.ExpiresAt = now.Add(90*24*time.Hour + 5*time.Minute)
		req.Job.ExpiresAt = doc.ExpiresAt
		resignCertDoc(t, &req, doc)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation when job expiresAt exceeds 90 days from now")
		}
	})

	t.Run("tampered certificate canonicalRepoUrl", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.CanonicalRepoURL = "https://github.com/attacker/evil"
		resignCertDoc(t, &req, doc)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on tampered canonicalRepoUrl")
		}
	})

	t.Run("tampered certificate repo name", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.Repo = "evil"
		resignCertDoc(t, &req, doc)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on tampered repo name")
		}
	})

	t.Run("tampered certificate analyzer reportHash", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.Analyzers[0].ReportHashSHA256 = crypto.SHA256Hex([]byte("forged-report"))
		resignCertDoc(t, &req, doc)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on tampered analyzer reportHash")
		}
	})

	t.Run("tampered certificate analyzer engineVersion", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.Analyzers[0].EngineVersion = "9.9.9-fake"
		resignCertDoc(t, &req, doc)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on tampered analyzer engineVersion")
		}
	})

	t.Run("missing analyzer summary in certificate document", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.Analyzers = doc.Analyzers[:3]
		resignCertDoc(t, &req, doc)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on missing analyzer summary")
		}
	})

	t.Run("duplicate analyzer summary in certificate document", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		var doc schema.CertificateDocument
		if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
			t.Fatalf("unmarshal certDoc: %v", err)
		}
		doc.Analyzers[1] = doc.Analyzers[0]
		resignCertDoc(t, &req, doc)
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation on duplicate analyzer summary")
		}
	})

	t.Run("noir attestation older than 24h rejected", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		req.Proof.Mode = "noir"
		resignAnalyzerIssuedAt(t, &req, pubKeys, 0, now.Add(-25*time.Hour))
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation when noir attestation is older than 24h")
		}
	})

	t.Run("noir attestation beyond 5m clock skew rejected", func(t *testing.T) {
		req, pubKeys, now := setupMonitorFixture(t)
		req.Proof.Mode = "noir"
		resignAnalyzerIssuedAt(t, &req, pubKeys, 2, now.Add(10*time.Minute))
		if err := EnforceSafety(req, pubKeys, now); err == nil {
			t.Fatal("expected safety violation when noir attestation exceeds 5m clock skew")
		}
	})
}

func TestEnforceSafetyAcceptsValidNoirFreshnessWindow(t *testing.T) {
	req, pubKeys, now := setupMonitorFixture(t)
	req.Proof.Mode = "noir"
	resignAnalyzerIssuedAt(t, &req, pubKeys, 0, now.Add(-23*time.Hour))
	resignAnalyzerIssuedAt(t, &req, pubKeys, 2, now.Add(4*time.Minute))
	if err := EnforceSafety(req, pubKeys, now); err != nil {
		t.Fatalf("expected valid noir freshness window to pass, got: %v", err)
	}
}

func TestEnforceSafetyAcceptsExact90DayValidity(t *testing.T) {
	req, pubKeys, now := setupMonitorFixture(t)
	var doc schema.CertificateDocument
	if err := json.Unmarshal(req.CertRawJSON, &doc); err != nil {
		t.Fatalf("unmarshal certDoc: %v", err)
	}
	doc.ExpiresAt = doc.IssuedAt.Add(90 * 24 * time.Hour)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal certDoc: %v", err)
	}
	req.Job.ExpiresAt = doc.ExpiresAt
	req.CertRawJSON = raw
	req.CertHashSHA256 = crypto.SHA256Hex(raw)
	if err := EnforceSafety(req, pubKeys, now); err != nil {
		t.Fatalf("expected exact 90-day validity to pass, got: %v", err)
	}
}

func TestEnforceGuaranteeRejectsOnTimeout(t *testing.T) {
	req, _, now := setupMonitorFixture(t)
	req.Job.State = schema.StateAnalyzing
	req.Job.CreatedAt = now.Add(-10 * time.Minute)

	next := EnforceGuarantee(req.Job, now, 5*time.Minute)
	if next != schema.StateRejected {
		t.Fatalf("expected REJECTED on timeout, got %s", next)
	}
}
