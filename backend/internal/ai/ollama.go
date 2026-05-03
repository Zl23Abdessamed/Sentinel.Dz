package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

const ollamaModel = "llama3.2:3b"

// ollamaChatJSON calls a local Ollama server (default :11434) with JSON-mode.
// Used as the third tier — last live attempt before falling to a static file.
// Spec §6.18: "kill WiFi mid-demo, voice classification still works."
func ollamaChatJSON(ctx context.Context, hc *http.Client, baseURL, system, user string) ([]byte, error) {
	body := map[string]any{
		"model":  ollamaModel,
		"format": "json",
		"stream": false,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"options": map[string]any{"temperature": 0.2},
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/chat", bytes.NewReader(raw))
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
		return nil, fmt.Errorf("ollama %d: %s", resp.StatusCode, string(b))
	}
	var parsed struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	if parsed.Message.Content == "" {
		return nil, fmt.Errorf("ollama: empty content")
	}
	return []byte(parsed.Message.Content), nil
}
