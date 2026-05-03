package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel-dz/backend/internal/ai"
	"sentinel-dz/backend/internal/ai/tools"
)

const (
	agentTimeout  = 60 * time.Second
	agentMaxIters = 5
)

type AgentRequest struct {
	Question string `json:"question" binding:"required,min=4,max=2000"`
}

// AgentHandler streams the function-calling loop as SSE so the frontend can
// render <ToolCallTrace> live ("Calling get_user_context…✓"). Built around the
// tools.Registry that's wired in cmd/server/main.go.
type AgentHandler struct {
	AI       *ai.Client
	Registry *tools.Registry
	System   string
}

func NewAgentHandler(c *ai.Client, r *tools.Registry, systemPrompt string) *AgentHandler {
	return &AgentHandler{AI: c, Registry: r, System: systemPrompt}
}

// Handle is mounted at POST /api/agent.
//
// Request: {"question": "..."}
// Response: text/event-stream with these event types:
//   - iter           : new loop iteration starting
//   - call_start     : tool dispatched
//   - call_complete  : tool result available (with duration_ms)
//   - answer         : final answer ready
//   - done           : stream terminator
//   - error          : fatal — stream ends after this
func (h *AgentHandler) Handle(c *gin.Context) {
	var req AgentRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "detail": err.Error()})
		return
	}

	c.Writer.Header().Set("Content-Type", "text/event-stream")
	c.Writer.Header().Set("Cache-Control", "no-cache")
	c.Writer.Header().Set("Connection", "keep-alive")
	c.Writer.Header().Set("X-Accel-Buffering", "no")
	c.Writer.WriteHeader(http.StatusOK)

	ctx, cancel := context.WithTimeout(c.Request.Context(), agentTimeout)
	defer cancel()

	defs := make([]ai.ToolDef, 0)
	for _, t := range h.Registry.All() {
		defs = append(defs, ai.ToolDef{
			Name:        t.Name,
			Description: t.Description,
			Parameters:  t.Schema,
		})
	}
	exec := func(ctx context.Context, name string, args json.RawMessage) (string, error) {
		t, ok := h.Registry.Get(name)
		if !ok {
			return "", fmt.Errorf("unknown tool: %s", name)
		}
		return t.Execute(ctx, args)
	}

	w := c.Writer
	onEvent := func(ev ai.ChatToolEvent) {
		writeSSE(w, ev.Phase, ev)
	}

	result, err := h.AI.ChatTools(ctx, h.System, req.Question, defs, exec, agentMaxIters, onEvent)
	if err != nil {
		writeSSE(w, "error", gin.H{"error": err.Error()})
		writeSSE(w, "done", gin.H{})
		return
	}

	writeSSE(w, "summary", gin.H{
		"answer": result.Answer,
		"trace":  result.Trace,
	})
	writeSSE(w, "done", gin.H{})
}

func writeSSE(w io.Writer, event string, data any) {
	payload, err := json.Marshal(data)
	if err != nil {
		payload = []byte(`{"error":"sse_marshal_failed"}`)
	}
	fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, payload)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}
