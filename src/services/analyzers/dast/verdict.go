package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"eth-adam/services/pkg/schema"
)

const (
	riskHigh = "High"

	confidenceFalsePositive = "False Positive"

	maxTextRunes = 200
	maxURLRunes  = 300
	maxInstances = 5
)

// alert is DASTAlert of openapi-internal.yaml: one per ZAP alert, with its first instances.
type alert struct {
	PluginID   string     `json:"pluginId"`
	AlertRef   string     `json:"alertRef"`
	Alert      string     `json:"alert"`
	Risk       string     `json:"risk"`
	Confidence string     `json:"confidence"`
	CWE        string     `json:"cweid"`
	URL        string     `json:"url"`
	Count      int        `json:"count"`
	Instances  []instance `json:"instances"`
}

type instance struct {
	Method   string `json:"method"`
	URL      string `json:"url"`
	Param    string `json:"param"`
	Attack   string `json:"attack"`
	Evidence string `json:"evidence"`
}

// zapReport holds the used fields of the traditional-json report.
type zapReport struct {
	Version string `json:"@version"`
	Site    []struct {
		Alerts []struct {
			PluginID   string `json:"pluginid"`
			AlertRef   string `json:"alertRef"`
			Name       string `json:"name"`
			RiskCode   string `json:"riskcode"`
			Confidence string `json:"confidence"`
			CWE        string `json:"cweid"`
			Instances  []struct {
				URI      string `json:"uri"`
				Method   string `json:"method"`
				Param    string `json:"param"`
				Attack   string `json:"attack"`
				Evidence string `json:"evidence"`
			} `json:"instances"`
		} `json:"alerts"`
	} `json:"site"`
}

// riskName is fail-closed: a code that ZAP does not document counts as High.
func riskName(code string) string {
	switch code {
	case "0":
		return "Informational"
	case "1":
		return "Low"
	case "2":
		return "Medium"
	}
	return riskHigh
}

func confidenceName(code string) string {
	switch code {
	case "0":
		return confidenceFalsePositive
	case "1":
		return "Low"
	case "2":
		return "Medium"
	case "3":
		return "High"
	}
	return "Unknown"
}

// parseReport normalises the report of ZAP: bounded and clean texts, deterministic order.
func parseReport(raw []byte) ([]alert, error) {
	var report zapReport
	if err := json.Unmarshal(raw, &report); err != nil {
		return nil, err
	}
	if report.Version == "" || report.Site == nil {
		return nil, errors.New("not a ZAP report")
	}
	alerts := []alert{}
	for _, site := range report.Site {
		for _, a := range site.Alerts {
			out := alert{
				PluginID: cleanText(a.PluginID, maxTextRunes), AlertRef: cleanText(a.AlertRef, maxTextRunes),
				Alert: cleanText(a.Name, maxTextRunes), Risk: riskName(a.RiskCode), Confidence: confidenceName(a.Confidence),
				CWE: cleanText(a.CWE, maxTextRunes), Count: len(a.Instances), Instances: []instance{},
			}
			for _, i := range a.Instances {
				out.Instances = append(out.Instances, instance{
					Method: cleanText(i.Method, maxTextRunes), URL: cleanText(i.URI, maxURLRunes),
					Param: cleanText(i.Param, maxTextRunes), Attack: cleanText(i.Attack, maxTextRunes), Evidence: cleanText(i.Evidence, maxTextRunes),
				})
			}
			slices.SortFunc(out.Instances, func(x, y instance) int {
				return cmp.Or(strings.Compare(x.URL, y.URL), strings.Compare(x.Method, y.Method), strings.Compare(x.Param, y.Param))
			})
			out.Instances = out.Instances[:min(len(out.Instances), maxInstances)]
			if len(out.Instances) > 0 {
				out.URL = out.Instances[0].URL
			}
			alerts = append(alerts, out)
		}
	}
	slices.SortStableFunc(alerts, func(x, y alert) int {
		return cmp.Or(strings.Compare(x.AlertRef, y.AlertRef), strings.Compare(x.URL, y.URL))
	})
	return alerts, nil
}

// verdictFor is fail-closed: an incomplete scan is ERROR even when it already has blocking alerts.
func verdictFor(alerts []alert, problems []string) schema.Verdict {
	if len(problems) > 0 {
		return schema.VerdictError
	}
	for _, a := range alerts {
		if a.Risk == riskHigh && a.Confidence != confidenceFalsePositive {
			return schema.VerdictFail
		}
	}
	return schema.VerdictPass
}

// coverageProblems decides whether the traffic seen by the relay is that of a complete scan of this job.
func coverageProblems(c coverage) []string {
	var problems []string
	if c.NonceErrors > 0 {
		problems = append(problems, "Risposte non provenienti dall'applicazione del job.")
	}
	if c.UsefulAnswers == 0 {
		problems = append(problems, "L'applicazione non ha dato nessuna risposta utile: superficie non analizzabile.")
	}
	if c.TransportErrors*10 > c.Requests {
		problems = append(problems, "Troppe richieste senza risposta durante la scansione.")
	}
	return problems
}

// cleanText removes control and bidirectional characters from a text of the application and bounds its length.
func cleanText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > limit {
		return string(r[:limit])
	}
	return s
}
