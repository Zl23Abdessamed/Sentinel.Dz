package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/gin-gonic/gin"

	"sentinel-dz/backend/internal/domain"
)

// PanicHandler is the One-Click Panic Bookmarklet target. The browser
// snippet captures URL + UA + screenshot and POSTs it here. This handler
// translates the panic body into an IntakeRequest and delegates to the
// existing intake pipeline (so injection scan + counter-AI + audit chain
// all run, channel just becomes BOOKMARKLET).
type PanicHandler struct {
	Intake *IntakeHandler
}

func NewPanicHandler(i *IntakeHandler) *PanicHandler {
	return &PanicHandler{Intake: i}
}

type PanicRequest struct {
	URL              string `json:"url" binding:"required"`
	UserAgent        string `json:"user_agent"`
	Language         string `json:"language"`
	Timezone         string `json:"timezone"`
	ScreenshotBase64 string `json:"screenshot_base64,omitempty"`
	NetworkStatus    string `json:"network_status,omitempty"`
	OptionalText     string `json:"optional_text,omitempty"`
	ReporterID       string `json:"reporter_id" binding:"required"`
	Department       string `json:"department,omitempty"`
	Institution      string `json:"institution,omitempty"`
}

// Handle answers POST /api/panic.
func (h *PanicHandler) Handle(c *gin.Context) {
	var p PanicRequest
	if err := c.ShouldBindJSON(&p); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "detail": err.Error()})
		return
	}

	text := p.OptionalText
	if text == "" {
		text = fmt.Sprintf("Signalement bookmarklet — page suspecte capturée: %s", p.URL)
	}

	intakeReq := IntakeRequest{
		Text:        text,
		ReporterID:  p.ReporterID,
		Channel:     domain.ChannelBookmarklet,
		Department:  p.Department,
		Institution: p.Institution,
		BookmarkletMeta: &BookmarkletMeta{
			URL:              p.URL,
			UserAgent:        p.UserAgent,
			Language:         p.Language,
			Timezone:         p.Timezone,
			ScreenshotBase64: p.ScreenshotBase64,
			ClientIP:         c.ClientIP(),
			NetworkStatus:    p.NetworkStatus,
		},
	}
	body, err := json.Marshal(intakeReq)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "marshal_failed", "detail": err.Error()})
		return
	}

	// Rewrite the request body so IntakeHandler.Handle reads our translated
	// payload as if it had been POSTed directly.
	c.Request.Body = io.NopCloser(bytes.NewReader(body))
	c.Request.ContentLength = int64(len(body))
	c.Request.Header.Set("Content-Type", "application/json")

	h.Intake.Handle(c)
}
