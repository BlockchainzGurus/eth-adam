package main

import (
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"eth-adam/services/pkg/schema"
)

const (
	maxFindings         = 100
	maxTitleRunes       = 200
	maxExplanationRunes = 2000
)

var (
	severities  = []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}
	assessments = []string{"CONFIRMED", "UNCERTAIN", "LIKELY_FALSE_POSITIVE"}
)

type modelFinding struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Severity    string `json:"severity"`
	CWE         string `json:"cwe"`
	Title       string `json:"title"`
	Explanation string `json:"explanation"`
}

type sastAssessment struct {
	Index       *int   `json:"index"`
	Assessment  string `json:"assessment"`
	Explanation string `json:"explanation"`
}

// answer is the document described by answerSchema.
type answer struct {
	StartNonce string           `json:"startNonce"`
	EndNonce   string           `json:"endNonce"`
	Verdict    schema.Verdict   `json:"verdict"`
	Findings   []modelFinding   `json:"findings"`
	SASTReview []sastAssessment `json:"sastReview"`
}

// parseAnswer accepts only an answer that respects the whole schema: unknown or repeated members, trailing data, wrong
// nonces, files or lines that do not exist are all errors. The texts are cleaned: they are written by a model that
// read untrusted data.
func parseAnswer(text string, n nonces, r review) (answer, error) {
	var a answer
	// The error is not wrapped: it could quote the answer.
	if err := jsonv2.Unmarshal([]byte(text), &a, jsonv2.RejectUnknownMembers(true)); err != nil {
		return answer{}, fmt.Errorf("%w: not the expected JSON", errModelAnswer)
	}
	if err := a.checkFrame(n, len(r.findings)); err != nil {
		return answer{}, err
	}
	for i := range a.Findings {
		if err := a.Findings[i].check(r.files); err != nil {
			return answer{}, err
		}
	}
	for i := range a.SASTReview {
		s := &a.SASTReview[i]
		if s.Index == nil || *s.Index < 0 || *s.Index >= len(r.findings) || !slices.Contains(assessments, s.Assessment) {
			return answer{}, fmt.Errorf("%w: SAST review", errModelAnswer)
		}
		s.Explanation = cleanText(s.Explanation, maxExplanationRunes)
	}
	return a, nil
}

// checkFrame validates everything but the elements of the two lists.
func (a *answer) checkFrame(n nonces, sastFindings int) error {
	switch {
	case a.StartNonce != n.start || a.EndNonce != n.end:
		return fmt.Errorf("%w: wrong nonce, the payload may have been cut", errModelAnswer)
	case a.Verdict != schema.VerdictPass && a.Verdict != schema.VerdictFail:
		return fmt.Errorf("%w: verdict", errModelAnswer)
	case a.Findings == nil || a.SASTReview == nil || len(a.Findings) > maxFindings || len(a.SASTReview) > sastFindings:
		return fmt.Errorf("%w: missing or too long lists", errModelAnswer)
	}
	return nil
}

// check validates a finding and replaces its alias with the path in the repository.
func (f *modelFinding) check(files []reviewedFile) error {
	i := slices.IndexFunc(files, func(r reviewedFile) bool { return r.Alias == f.File })
	if i < 0 || f.Line < 1 || f.Line > files[i].Lines || !slices.Contains(severities, f.Severity) {
		return fmt.Errorf("%w: finding", errModelAnswer)
	}
	f.File = files[i].Path
	f.CWE = cweRe.FindString(f.CWE)
	f.Title = cleanText(f.Title, maxTitleRunes)
	f.Explanation = cleanText(f.Explanation, maxExplanationRunes)
	if f.Title == "" {
		return fmt.Errorf("%w: finding without title", errModelAnswer)
	}
	return nil
}

// cleanText removes control and bidirectional characters and bounds the length.
func cleanText(s string, limit int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, s))
	if r := []rune(s); len(r) > limit {
		return string(r[:limit])
	}
	return s
}

// combine is the only place where a PASS is born. The model can confirm or worsen the SAST verdict, never improve it
// (AC-INT-CERT-01), and its own PASS does not cancel a HIGH or CRITICAL finding it reported.
func combine(sast schema.Verdict, a answer) schema.Verdict {
	switch {
	case sast != schema.VerdictPass && sast != schema.VerdictFail:
		return schema.VerdictError
	case sast == schema.VerdictFail, a.Verdict == schema.VerdictFail:
		return schema.VerdictFail
	case a.Verdict != schema.VerdictPass:
		return schema.VerdictError
	}
	for _, f := range a.Findings {
		if f.Severity == "HIGH" || f.Severity == "CRITICAL" {
			return schema.VerdictFail
		}
	}
	return schema.VerdictPass
}
