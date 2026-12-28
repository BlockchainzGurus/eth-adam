package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// geminiHost is a constant: neither the request nor the environment can send the code or the key elsewhere.
const geminiHost = "https://generativelanguage.googleapis.com"

var geminiModelRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)

type geminiBackend struct {
	base, model string
	key         string // only in the x-goog-api-key header, never in a URL, an error or a log
	client      *http.Client
}

func newGeminiBackend(key, model string) (*geminiBackend, error) {
	if !geminiModelRe.MatchString(model) {
		return nil, errors.New("GEMINI_MODEL is not a valid model name")
	}
	return &geminiBackend{base: geminiHost, model: model, key: key, client: newHTTPClient(nil)}, nil
}

func (g *geminiBackend) kind() string            { return backendGemini }
func (g *geminiBackend) configuredModel() string { return g.model }

type geminiPart struct {
	Text    string `json:"text"`
	Thought bool   `json:"thought,omitempty"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiRequest struct {
	SystemInstruction geminiContent   `json:"systemInstruction"`
	Contents          []geminiContent `json:"contents"`
	GenerationConfig  struct {
		Temperature        float64         `json:"temperature"`
		CandidateCount     int             `json:"candidateCount"`
		MaxOutputTokens    int             `json:"maxOutputTokens"`
		ResponseMimeType   string          `json:"responseMimeType"`
		ResponseJSONSchema json.RawMessage `json:"responseJsonSchema"`
	} `json:"generationConfig"`
}

type geminiResponse struct {
	Candidates []struct {
		Content      geminiContent `json:"content"`
		FinishReason string        `json:"finishReason"`
	} `json:"candidates"`
	PromptFeedback struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback"`
	ModelVersion string `json:"modelVersion"`
}

func (g *geminiBackend) ask(ctx context.Context, system, user string) (modelAnswer, error) {
	in := geminiRequest{
		SystemInstruction: geminiContent{Parts: []geminiPart{{Text: system}}},
		Contents:          []geminiContent{{Role: "user", Parts: []geminiPart{{Text: user}}}},
	}
	in.GenerationConfig.CandidateCount = 1
	in.GenerationConfig.MaxOutputTokens = maxOutputTokens
	in.GenerationConfig.ResponseMimeType = "application/json"
	in.GenerationConfig.ResponseJSONSchema = json.RawMessage(answerSchema)
	body, err := json.Marshal(in)
	if err != nil {
		return modelAnswer{}, err
	}
	endpoint := g.base + "/v1beta/models/" + url.PathEscape(g.model) + ":generateContent"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return modelAnswer{}, errBackendFailed
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", g.key)
	raw, err := send(g.client, req)
	if err != nil {
		return modelAnswer{}, err
	}
	return parseGemini(raw)
}

func parseGemini(raw []byte) (modelAnswer, error) {
	var out geminiResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return modelAnswer{}, errModelAnswer
	}
	if out.PromptFeedback.BlockReason != "" || len(out.Candidates) == 0 {
		return modelAnswer{}, errModelRefused
	}
	if len(out.Candidates) != 1 {
		return modelAnswer{}, errModelAnswer
	}
	switch out.Candidates[0].FinishReason {
	case "STOP":
	case "MAX_TOKENS", "":
		return modelAnswer{}, errModelStopped
	default: // SAFETY, RECITATION, PROHIBITED_CONTENT, ...
		return modelAnswer{}, errModelRefused
	}
	var text strings.Builder
	for _, p := range out.Candidates[0].Content.Parts {
		if !p.Thought {
			text.WriteString(p.Text)
		}
	}
	return newAnswer(out.ModelVersion, text.String())
}
