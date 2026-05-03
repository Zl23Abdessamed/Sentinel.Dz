package handlers

import (
	"encoding/json"
	"net/http"

	"github.com/gin-gonic/gin"

	"sentinel-dz/backend/internal/audit"
	"sentinel-dz/backend/internal/repo"
	"sentinel-dz/backend/internal/ws"
)

// WhisperHandler exposes the Whisper Mode read endpoints. Window CREATE
// happens automatically in the whisper monitor goroutine when it sees a new
// incident with category=WHISPER. The 2-of-3 unlock is forbidden for whispers
// (handled in unlock.go).
type WhisperHandler struct {
	Whispers repo.WhisperRepo
	Audit    *audit.Chain
	Hub      *ws.Hub
}

func NewWhisperHandler(w repo.WhisperRepo, c *audit.Chain, hub *ws.Hub) *WhisperHandler {
	return &WhisperHandler{Whispers: w, Audit: c, Hub: hub}
}

// List answers GET /api/whispers — visible to RSSI/DPO only in production;
// here every caller sees them (the auth middleware will gate later).
func (h *WhisperHandler) List(c *gin.Context) {
	windows, err := h.Whispers.ListActiveWindows(c.Request.Context(), 100)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed", "detail": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"count": len(windows), "windows": windows})
}

// Get answers GET /api/whisper/:id
func (h *WhisperHandler) Get(c *gin.Context) {
	w, err := h.Whispers.GetWindow(c.Request.Context(), c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "window_not_found", "detail": err.Error()})
		return
	}
	c.JSON(http.StatusOK, w)
}

// AppendSignal answers POST /api/whisper/:id/signal
// Body: any JSON object describing the correlating signal (suspicious login,
// mass file access, etc.). Auto-escalates the linked incident if the signal
// has "escalate":true.
func (h *WhisperHandler) AppendSignal(c *gin.Context) {
	id := c.Param("id")
	rawBody, err := c.GetRawData()
	if err != nil || len(rawBody) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing_signal_body"})
		return
	}
	if err := h.Whispers.AppendSignal(c.Request.Context(), id, string(rawBody)); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "append_failed", "detail": err.Error()})
		return
	}
	w, _ := h.Whispers.GetWindow(c.Request.Context(), id)
	if w != nil {
		auditPayload, _ := json.Marshal(map[string]any{
			"window_id": id,
			"signal":    json.RawMessage(rawBody),
		})
		_, _ = h.Audit.Append(c.Request.Context(), w.IncidentID, "system", "WHISPER_SIGNAL_APPENDED", auditPayload)

		h.Hub.Broadcast(ws.Event{
			Type: "WHISPER_SIGNAL",
			Data: gin.H{"window_id": id, "incident_id": w.IncidentID},
		})
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "window_id": id})
}
