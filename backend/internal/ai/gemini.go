package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// gemini-2.5-flash: stable Gemini Flash with JSON mode + healthy free quota.
// The previous `gemini-2.0-flash-exp` was retired and started returning 404 on
// every call, which silently dropped the cascade onto the static fallback —
// the exact symptom of the "every voice input returns the same phishing text"
// bug seen on stage. 2.5-flash is the current recommended Flash tier.
const geminiURL = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"

// geminiChatJSON calls Gemini 2.5 Flash with JSON-mode generation config.
// Used as the second tier in the cascade (Groq → Gemini → Ollama → fallback).
func geminiChatJSON(ctx context.Context, hc *http.Client, apiKey, system, user string) ([]byte, error) {
	body := map[string]any{
		"system_instruction": map[string]any{
			"parts": []map[string]string{{"text": system}},
		},
		"contents": []map[string]any{
			{"parts": []map[string]string{{"text": user}}},
		},
		"generationConfig": map[string]any{
			"responseMimeType": "application/json",
			"temperature":      0.2,
		},
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, geminiURL+"?key="+apiKey, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("gemini %d: %s", resp.StatusCode, string(b))
	}
	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	if len(parsed.Candidates) == 0 || len(parsed.Candidates[0].Content.Parts) == 0 {
		return nil, fmt.Errorf("gemini: empty response")
	}
	return []byte(parsed.Candidates[0].Content.Parts[0].Text), nil
}
