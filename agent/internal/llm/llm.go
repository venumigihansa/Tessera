// Package llm is the agent's language model: Gemini with tool calling, or a
// scripted stand-in for demos and tests when no API key is set.
//
// Both speak the genai types: the history is a list of *genai.Content and the
// model answers with text or with function calls.
package llm

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/genai"
)

// Model produces the next model turn.
type Model interface {
	Name() string
	Next(ctx context.Context, system string, history []*genai.Content, tools []*genai.FunctionDeclaration) (*genai.Content, error)
}

// Gemini calls the Gemini API.
type Gemini struct {
	client *genai.Client
	model  string
}

// NewGemini creates a Gemini model. The key is passed in explicitly (not
// read from the environment by the SDK) so the caller controls where it
// comes from; it is never logged.
func NewGemini(ctx context.Context, apiKey, model string) (*Gemini, error) {
	if apiKey == "" {
		return nil, errors.New("gemini: no API key")
	}
	c, err := genai.NewClient(ctx, &genai.ClientConfig{APIKey: apiKey, Backend: genai.BackendGeminiAPI})
	if err != nil {
		return nil, fmt.Errorf("gemini: %w", err)
	}
	return &Gemini{client: c, model: model}, nil
}

func (g *Gemini) Name() string { return "gemini (" + g.model + ")" }

func (g *Gemini) Next(ctx context.Context, system string, history []*genai.Content, tools []*genai.FunctionDeclaration) (*genai.Content, error) {
	temp := float32(0.2)
	cfg := &genai.GenerateContentConfig{
		SystemInstruction: genai.NewContentFromText(system, genai.RoleUser),
		Temperature:       &temp,
	}
	if len(tools) > 0 {
		cfg.Tools = []*genai.Tool{{FunctionDeclarations: tools}}
	}
	var resp *genai.GenerateContentResponse
	var err error
	// Retry briefly on overload (503) and rate limiting (429).
	for attempt := 0; ; attempt++ {
		resp, err = g.client.Models.GenerateContent(ctx, g.model, history, cfg)
		var apiErr genai.APIError
		if err == nil || attempt == 3 || !errors.As(err, &apiErr) || (apiErr.Code != 503 && apiErr.Code != 429) {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(1<<attempt) * time.Second):
		}
	}
	if err != nil {
		return nil, fmt.Errorf("gemini: %w", err)
	}
	if len(resp.Candidates) == 0 || resp.Candidates[0].Content == nil {
		return nil, errors.New("gemini: empty response")
	}
	// Return the content as-is: it may carry thought signatures that must be
	// sent back unchanged with the function results.
	c := resp.Candidates[0].Content
	c.Role = genai.RoleModel
	return c, nil
}
