package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	groqChatURL  = "https://api.groq.com/openai/v1/chat/completions"
	groqAudioURL = "https://api.groq.com/openai/v1/audio/transcriptions"
	groqModel    = "llama-3.3-70b-versatile"
	whisperModel = "whisper-large-v3"
)

// TranscribeSource indicates which provider produced a transcript so the
// handler can surface it to the UI ("source: whisper-groq | fallback-static").
type TranscribeSource string

const (
	SourceWhisperGroq TranscribeSource = "whisper-groq"
	SourceFallback    TranscribeSource = "fallback-static"
)

// ToolDef is the AI-side description of a callable tool, decoupled from the
// runtime implementation in internal/ai/tools so this package stays cycle-free.
type ToolDef struct {
	Name        string
	Description string
	Parameters  map[string]any
}

// ToolExecutor is the bridge the handler installs to dispatch tool calls back
// to the tools.Registry without making the ai package import tools.
type ToolExecutor func(ctx context.Context, name string, args json.RawMessage) (string, error)

// ChatToolCall is one entry in the visible reasoning trace that the agent
// streams to the UI (<ToolCallTrace> component).
type ChatToolCall struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Args       json.RawMessage `json:"args"`
	Result     string          `json:"result,omitempty"`
	Error      string          `json:"error,omitempty"`
	DurationMs int64           `json:"duration_ms"`
}

// ChatToolEvent is what the SSE callback receives. Phase = "iter" |
// "call_start" | "call_complete" | "answer".
type ChatToolEvent struct {
	Phase    string        `json:"phase"`
	Iter     int           `json:"iter,omitempty"`
	ToolCall *ChatToolCall `json:"tool_call,omitempty"`
	Answer   string        `json:"answer,omitempty"`
}

// ChatToolsResult is the final return value once the loop terminates.
type ChatToolsResult struct {
	Answer string         `json:"answer"`
	Trace  []ChatToolCall `json:"trace"`
}

// ErrNoProvider is returned when every provider in the cascade fails AND no
// static fallback file matches. Callers (handlers) should surface this as 502.
var ErrNoProvider = errors.New("ai: no provider succeeded (cascade exhausted)")

// Client orchestrates the Groq → Gemini → Ollama → static-fallback cascade
// described in spec §6.18. Every AI call goes through ChatJSON.
type Client struct {
	GroqAPIKey   string
	GeminiAPIKey string
	OllamaURL    string
	FallbackDir  string
	HTTP         *http.Client
}

func NewClient(groqKey, geminiKey, ollamaURL, fallbackDir string) *Client {
	return &Client{
		GroqAPIKey:   groqKey,
		GeminiAPIKey: geminiKey,
		OllamaURL:    ollamaURL,
		FallbackDir:  fallbackDir,
		HTTP:         &http.Client{Timeout: 30 * time.Second},
	}
}

// ChatJSON returns a raw JSON document. Cascade order is Groq → Gemini →
// Ollama → static fallback file. The first provider to return without error
// wins. Demo audience never sees the fallback unless every live call failed.
//
// Provider errors are logged (warn level) so an exhausted free-tier quota or a
// retired model name surfaces immediately in server.log instead of silently
// dropping the cascade onto the static fallback.
func (c *Client) ChatJSON(ctx context.Context, system, user string) ([]byte, error) {
	if c.GroqAPIKey != "" {
		out, err := c.groqChatJSON(ctx, system, user)
		if err == nil {
			return out, nil
		}
		log.Printf("ai cascade: groq failed → %v", truncErr(err))
	}
	if c.GeminiAPIKey != "" {
		out, err := geminiChatJSON(ctx, c.HTTP, c.GeminiAPIKey, system, user)
		if err == nil {
			return out, nil
		}
		log.Printf("ai cascade: gemini failed → %v", truncErr(err))
	}
	if c.OllamaURL != "" {
		out, err := ollamaChatJSON(ctx, c.HTTP, c.OllamaURL, system, user)
		if err == nil {
			return out, nil
		}
		log.Printf("ai cascade: ollama failed → %v", truncErr(err))
	}
	if data, err := c.loadFallback(user); err == nil {
		log.Printf("ai cascade: ALL LIVE PROVIDERS FAILED — serving static fallback (%d bytes). Check provider quotas / model names.", len(data))
		return data, nil
	}
	return nil, ErrNoProvider
}

// truncErr keeps log lines short — provider errors can include 1KB+ of HTML
// / JSON payloads which would otherwise drown the log.
func truncErr(err error) string {
	s := err.Error()
	if len(s) > 240 {
		return s[:240] + "…"
	}
	return s
}

func (c *Client) groqChatJSON(ctx context.Context, system, user string) ([]byte, error) {
	body := map[string]any{
		"model":           groqModel,
		"response_format": map[string]string{"type": "json_object"},
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"temperature": 0.2,
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, groqChatURL, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.GroqAPIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("groq %d: %s", resp.StatusCode, string(b))
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	if len(parsed.Choices) == 0 {
		return nil, errors.New("groq: empty choices")
	}
	return []byte(parsed.Choices[0].Message.Content), nil
}

// loadFallback picks an appropriate static fixture from FallbackDir.
//
// The heuristic over the user prompt is intentionally generous: when ALL live
// AI providers are down (typical cause: free-tier quota exhausted) the user
// otherwise gets the phishing template no matter what they said, which is the
// "every voice returns the same summary" stage bug. Now we look for Darija +
// French + Arabic + English keywords for each of the three demo categories
// before defaulting to phishing.
//
// A missing file simply propagates as an error so the caller can return
// ErrNoProvider.
func (c *Client) loadFallback(userPrompt string) ([]byte, error) {
	if c.FallbackDir == "" {
		return nil, errors.New("no fallback dir configured")
	}
	name := "intake_phishing_p2.json"
	lower := strings.ToLower(userPrompt)
	switch {
	case containsAny(lower,
		// French / English
		"ransomware", "rançon", "rancon", "chiffr", "encrypted", "crypter",
		"bitcoin", "wallet", ".locked", "readme.txt", "decrypt",
		// Darija (Latin)
		"chyfru", "shyfru", "chafrou", "ma n9darch n7all",
		// Arabic
		"فدية", "مشفر", "تشفير"):
		name = "intake_ransomware_p1.json"
	case containsAny(lower,
		// French / English
		"perdu", "perdue", "volé", "vole", "vol ", "stolen", "lost device",
		"lost", "laptop", "ordinateur portable", "tablette", "tablet",
		"téléphone", "telephone", "smartphone", "phone", "usb", "disque dur",
		"clé usb", "cle usb", "thumb drive",
		// Darija (Latin) — phone fell / lost / stolen
		"telefon", "telefoni", "tlifoni", "portable dyali", "tah men",
		"tah f", "ki tla3", "wda3", "wda3t", "sra9", "sara9",
		// Arabic
		"ضاع", "ضاعت", "سرق", "سرقت", "هاتف", "محمول", "جهاز"):
		name = "intake_lost_device_p3.json"
	}
	return os.ReadFile(filepath.Join(c.FallbackDir, name))
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

// Transcribe sends audio to Groq Whisper Large v3 and returns the raw text in
// the requested source language (default "ar" — handles Darija + code-switched
// French per spec §6.2). On any provider error the canned Darija demo line
// from /fallbacks/transcript_demo_darija.txt is returned so the stage demo
// never breaks. The second return value tells callers which path was used.
func (c *Client) Transcribe(ctx context.Context, audio io.Reader, filename, language string) (string, TranscribeSource, error) {
	if language == "" {
		language = "ar"
	}
	if filename == "" {
		filename = "audio.webm"
	}

	audioBytes, err := io.ReadAll(audio)
	if err != nil {
		return "", "", fmt.Errorf("read audio: %w", err)
	}
	if len(audioBytes) == 0 {
		return "", "", errors.New("empty audio body")
	}

	if c.GroqAPIKey != "" {
		if text, err := c.groqTranscribe(ctx, bytes.NewReader(audioBytes), filename, language); err == nil {
			return text, SourceWhisperGroq, nil
		}
	}

	text, err := c.loadFallbackTranscript()
	if err != nil {
		return "", "", err
	}
	return text, SourceFallback, nil
}

func (c *Client) groqTranscribe(ctx context.Context, audio io.Reader, filename, language string) (string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)

	fileWriter, err := w.CreateFormFile("file", filename)
	if err != nil {
		return "", fmt.Errorf("multipart create: %w", err)
	}
	if _, err := io.Copy(fileWriter, audio); err != nil {
		return "", fmt.Errorf("multipart copy: %w", err)
	}
	for k, v := range map[string]string{
		"model":           whisperModel,
		"language":        language,
		"temperature":     "0",
		"response_format": "json",
	} {
		if err := w.WriteField(k, v); err != nil {
			return "", fmt.Errorf("multipart field %s: %w", k, err)
		}
	}
	if err := w.Close(); err != nil {
		return "", fmt.Errorf("multipart close: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, groqAudioURL, &buf)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.GroqAPIKey)
	req.Header.Set("Content-Type", w.FormDataContentType())

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("groq whisper %d: %s", resp.StatusCode, string(b))
	}
	var parsed struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", err
	}
	return strings.TrimSpace(parsed.Text), nil
}

func (c *Client) loadFallbackTranscript() (string, error) {
	if c.FallbackDir == "" {
		return "", ErrNoProvider
	}
	data, err := os.ReadFile(filepath.Join(c.FallbackDir, "transcript_demo_darija.txt"))
	if err != nil {
		return "", ErrNoProvider
	}
	return strings.TrimSpace(string(data)), nil
}

// ChatTools runs the Groq function-calling loop with up to maxIters round-trips.
// Every tool call is emitted via onEvent so the SSE handler can stream a live
// "AI reasoning" trace to the frontend (<ToolCallTrace>). When no Groq key is
// configured the function falls through to a pre-recorded trace so the demo
// never goes silent on stage.
func (c *Client) ChatTools(
	ctx context.Context,
	system, userPrompt string,
	defs []ToolDef,
	exec ToolExecutor,
	maxIters int,
	onEvent func(ChatToolEvent),
) (*ChatToolsResult, error) {
	if maxIters <= 0 {
		maxIters = 5
	}
	if c.GroqAPIKey == "" {
		return c.replayAgentFallback(ctx, userPrompt, exec, onEvent)
	}

	groqTools := make([]map[string]any, 0, len(defs))
	for _, d := range defs {
		groqTools = append(groqTools, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        d.Name,
				"description": d.Description,
				"parameters":  d.Parameters,
			},
		})
	}

	messages := []map[string]any{
		{"role": "system", "content": system},
		{"role": "user", "content": userPrompt},
	}
	trace := make([]ChatToolCall, 0, 4)

	for iter := 0; iter < maxIters; iter++ {
		emitEvent(onEvent, ChatToolEvent{Phase: "iter", Iter: iter + 1})

		body := map[string]any{
			"model":       groqModel,
			"messages":    messages,
			"tools":       groqTools,
			"tool_choice": "auto",
			"temperature": 0.2,
		}
		raw, _ := json.Marshal(body)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, groqChatURL, bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+c.GroqAPIKey)
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		respBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 400 {
			return nil, fmt.Errorf("groq chat-tools %d: %s", resp.StatusCode, string(respBody))
		}

		var parsed struct {
			Choices []struct {
				Message struct {
					Content   string `json:"content"`
					ToolCalls []struct {
						ID       string `json:"id"`
						Type     string `json:"type"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls,omitempty"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			return nil, fmt.Errorf("groq chat-tools decode: %w", err)
		}
		if len(parsed.Choices) == 0 {
			return nil, errors.New("groq chat-tools: empty choices")
		}
		msg := parsed.Choices[0].Message

		if len(msg.ToolCalls) == 0 {
			emitEvent(onEvent, ChatToolEvent{Phase: "answer", Answer: msg.Content})
			return &ChatToolsResult{Answer: msg.Content, Trace: trace}, nil
		}

		// Append assistant turn (with the model's tool_calls) before tool results.
		assistantTurn := map[string]any{
			"role":       "assistant",
			"content":    msg.Content,
			"tool_calls": msg.ToolCalls,
		}
		messages = append(messages, assistantTurn)

		for _, tc := range msg.ToolCalls {
			start := time.Now()
			call := ChatToolCall{
				ID:   tc.ID,
				Name: tc.Function.Name,
				Args: json.RawMessage(tc.Function.Arguments),
			}
			emitEvent(onEvent, ChatToolEvent{Phase: "call_start", ToolCall: &call})

			result, execErr := exec(ctx, tc.Function.Name, json.RawMessage(tc.Function.Arguments))
			call.DurationMs = time.Since(start).Milliseconds()
			if execErr != nil {
				call.Error = execErr.Error()
				result = `{"error":"` + escapeJSONString(execErr.Error()) + `"}`
			} else {
				call.Result = result
			}
			trace = append(trace, call)
			emitEvent(onEvent, ChatToolEvent{Phase: "call_complete", ToolCall: &call})

			messages = append(messages, map[string]any{
				"role":         "tool",
				"tool_call_id": tc.ID,
				"name":         tc.Function.Name,
				"content":      result,
			})
		}
	}
	return nil, fmt.Errorf("agent: %d iterations reached without final answer", maxIters)
}

// replayAgentFallback streams a pre-recorded tool-call trace + answer when no
// live AI provider is reachable. The recording lives at
// fallbacks/agent_phishing_query.json. Real tools are still executed (so the
// trace shows real data) — only the orchestration is canned.
func (c *Client) replayAgentFallback(ctx context.Context, userPrompt string, exec ToolExecutor, onEvent func(ChatToolEvent)) (*ChatToolsResult, error) {
	if c.FallbackDir == "" {
		return nil, ErrNoProvider
	}
	name := "agent_phishing_query.json"
	lower := strings.ToLower(userPrompt)
	switch {
	case strings.Contains(lower, "ransomware"), strings.Contains(lower, "rançon"):
		name = "agent_ransomware_query.json"
	}
	data, err := os.ReadFile(filepath.Join(c.FallbackDir, name))
	if err != nil {
		return nil, fmt.Errorf("agent fallback %s: %w", name, err)
	}
	var fb struct {
		Steps []struct {
			Tool    string          `json:"tool"`
			Args    json.RawMessage `json:"args"`
			DelayMs int             `json:"delay_ms"`
		} `json:"steps"`
		Answer       string `json:"answer"`
		FinalDelayMs int    `json:"final_delay_ms"`
	}
	if err := json.Unmarshal(data, &fb); err != nil {
		return nil, fmt.Errorf("agent fallback decode: %w", err)
	}

	trace := make([]ChatToolCall, 0, len(fb.Steps))
	for i, s := range fb.Steps {
		emitEvent(onEvent, ChatToolEvent{Phase: "iter", Iter: i + 1})
		if s.DelayMs > 0 {
			if err := sleepCtx(ctx, time.Duration(s.DelayMs)*time.Millisecond); err != nil {
				return nil, err
			}
		}
		callID := fmt.Sprintf("call_fallback_%d", i)
		call := ChatToolCall{ID: callID, Name: s.Tool, Args: s.Args}
		emitEvent(onEvent, ChatToolEvent{Phase: "call_start", ToolCall: &call})

		start := time.Now()
		result, err := exec(ctx, s.Tool, s.Args)
		call.DurationMs = time.Since(start).Milliseconds()
		if err != nil {
			call.Error = err.Error()
		} else {
			call.Result = result
		}
		trace = append(trace, call)
		emitEvent(onEvent, ChatToolEvent{Phase: "call_complete", ToolCall: &call})
	}
	if fb.FinalDelayMs > 0 {
		if err := sleepCtx(ctx, time.Duration(fb.FinalDelayMs)*time.Millisecond); err != nil {
			return nil, err
		}
	}
	emitEvent(onEvent, ChatToolEvent{Phase: "answer", Answer: fb.Answer})
	return &ChatToolsResult{Answer: fb.Answer, Trace: trace}, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func emitEvent(cb func(ChatToolEvent), ev ChatToolEvent) {
	if cb != nil {
		cb(ev)
	}
}

func escapeJSONString(s string) string {
	b, _ := json.Marshal(s)
	if len(b) >= 2 {
		return string(b[1 : len(b)-1])
	}
	return s
}

// ChatStream streams the model's response token-by-token via the onToken
// callback. Used for the closing report and the bulletin (spec §6.4 / §6.5).
// Falls through to a static text file replayed at typing speed when no live
// provider responds — keeps the streaming visual alive on stage.
func (c *Client) ChatStream(ctx context.Context, system, user string, onToken func(string)) error {
	if onToken == nil {
		return errors.New("ChatStream: nil onToken")
	}
	if c.GroqAPIKey != "" {
		if err := c.groqChatStream(ctx, system, user, onToken); err == nil {
			return nil
		}
	}
	return c.replayStreamFallback(ctx, user, onToken)
}

func (c *Client) groqChatStream(ctx context.Context, system, user string, onToken func(string)) error {
	body := map[string]any{
		"model": groqModel,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"stream":      true,
		"temperature": 0.3,
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, groqChatURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.GroqAPIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("groq stream %d: %s", resp.StatusCode, string(b))
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		data := strings.TrimPrefix(line, "data: ")
		if data == "[DONE]" {
			return nil
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			continue
		}
		if len(chunk.Choices) == 0 {
			continue
		}
		if content := chunk.Choices[0].Delta.Content; content != "" {
			onToken(content)
		}
	}
	return scanner.Err()
}

// replayStreamFallback streams a static fixture word-by-word with realistic
// pacing. Used when no live provider succeeds — the audience can't tell.
func (c *Client) replayStreamFallback(ctx context.Context, userPrompt string, onToken func(string)) error {
	if c.FallbackDir == "" {
		return ErrNoProvider
	}
	name := "report_phishing_p2.txt"
	lower := strings.ToLower(userPrompt)
	switch {
	case strings.Contains(lower, "bulletin"), strings.Contains(lower, "hebdomadaire"), strings.Contains(lower, "weekly digest"):
		name = "report_bulletin_week.txt"
	case strings.Contains(lower, "ransomware"), strings.Contains(lower, "rançon"), strings.Contains(lower, "chiffr"):
		name = "report_ransomware_p1.txt"
	case strings.Contains(lower, "lost device"), strings.Contains(lower, "perdu"), strings.Contains(lower, "usb"):
		name = "report_lost_device_p3.txt"
	}
	data, err := os.ReadFile(filepath.Join(c.FallbackDir, name))
	if err != nil {
		return fmt.Errorf("stream fallback %s: %w", name, err)
	}
	parts := strings.SplitAfter(string(data), " ")
	for _, p := range parts {
		if p == "" {
			continue
		}
		onToken(p)
		if err := sleepCtx(ctx, 35*time.Millisecond); err != nil {
			return err
		}
	}
	return nil
}
