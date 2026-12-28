package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// localBackend talks to an OpenAI compatible server on a private address: vLLM, Ollama, LM Studio or llama-server.
type localBackend struct {
	base, model string
	client      *http.Client
}

func newLocalBackend(baseURL, model string) (*localBackend, error) {
	if err := checkBaseURL(baseURL); err != nil {
		return nil, fmt.Errorf("LOCAL_LLM_BASE_URL: %w", err)
	}
	if !validModelName(model) {
		return nil, errors.New("LOCAL_LLM_MODEL must be 1-64 printable ASCII characters")
	}
	return &localBackend{base: strings.TrimRight(baseURL, "/"), model: model, client: localHTTPClient()}, nil
}

func (l *localBackend) kind() string            { return backendLocal }
func (l *localBackend) configuredModel() string { return l.model }

type jsonSchemaFormat struct {
	Type       string `json:"type"`
	JSONSchema struct {
		Name   string          `json:"name"`
		Strict bool            `json:"strict"`
		Schema json.RawMessage `json:"schema"`
	} `json:"json_schema"`
}

type localRequest struct {
	Model          string           `json:"model"`
	Messages       []chatMessage    `json:"messages"`
	MaxTokens      int              `json:"max_tokens"`
	Temperature    float64          `json:"temperature"`
	ResponseFormat jsonSchemaFormat `json:"response_format"`
}

type localResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content string `json:"content"`
			Refusal string `json:"refusal"`
		} `json:"message"`
	} `json:"choices"`
}

func (l *localBackend) ask(ctx context.Context, system, user string) (modelAnswer, error) {
	in := localRequest{
		Model:     l.model,
		Messages:  []chatMessage{{Role: "system", Content: system}, {Role: "user", Content: user}},
		MaxTokens: maxOutputTokens,
	}
	in.ResponseFormat.Type = "json_schema"
	in.ResponseFormat.JSONSchema.Name = "security_review"
	in.ResponseFormat.JSONSchema.Strict = true
	in.ResponseFormat.JSONSchema.Schema = json.RawMessage(answerSchema)
	body, err := json.Marshal(in)
	if err != nil {
		return modelAnswer{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.base+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return modelAnswer{}, errBackendFailed
	}
	req.Header.Set("Content-Type", "application/json")
	raw, err := send(l.client, req)
	if err != nil {
		return modelAnswer{}, err
	}
	return parseLocal(raw)
}

func parseLocal(raw []byte) (modelAnswer, error) {
	var out localResponse
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) != 1 {
		return modelAnswer{}, errModelAnswer
	}
	choice := out.Choices[0]
	switch {
	case choice.Message.Refusal != "" || choice.FinishReason == "content_filter":
		return modelAnswer{}, errModelRefused
	case choice.FinishReason != "stop":
		return modelAnswer{}, errModelStopped
	}
	return newAnswer(out.Model, choice.Message.Content)
}
