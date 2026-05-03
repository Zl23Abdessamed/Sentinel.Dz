package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel-dz/backend/internal/ai"
)

const (
	transcribeMaxBytes = 25 * 1024 * 1024 // 25 MB — matches Groq Whisper hard limit
	transcribeTimeout  = 60 * time.Second
)

// allowedTranscribeLanguages matches the languages we surface in the 3-column
// transcription panel (Darija via "ar" → frontend then translates to fr / ar
// formal via separate chat calls per spec §6.2).
var allowedTranscribeLanguages = map[string]bool{"ar": true, "fr": true, "en": true}

// TranscribeHandler wraps the Whisper call. The handler stays small because
// the cascade (Groq → static fallback) lives in ai.Client.Transcribe.
type TranscribeHandler struct {
	AI *ai.Client
}

func NewTranscribeHandler(c *ai.Client) *TranscribeHandler {
	return &TranscribeHandler{AI: c}
}

type TranscribeResponse struct {
	Transcript string              `json:"transcript"`
	Language   string              `json:"language"`
	Filename   string              `json:"filename"`
	Bytes      int64               `json:"bytes"`
	Source     ai.TranscribeSource `json:"source"`
}

// Handle is mounted at POST /api/transcribe.
//
// Request: multipart/form-data
//   - file     : audio blob (webm/opus from MediaRecorder, or any Whisper-supported codec)
//   - language : "ar" (default) | "fr" | "en"
//
// Response: TranscribeResponse JSON.
func (h *TranscribeHandler) Handle(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, transcribeMaxBytes)

	file, header, err := c.Request.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing_file", "detail": err.Error()})
		return
	}
	defer file.Close()

	language := c.DefaultPostForm("language", "ar")
	if !allowedTranscribeLanguages[language] {
		language = "ar"
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), transcribeTimeout)
	defer cancel()

	text, source, err := h.AI.Transcribe(ctx, file, header.Filename, language)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": "transcription_failed", "detail": err.Error()})
		return
	}

	c.JSON(http.StatusOK, TranscribeResponse{
		Transcript: text,
		Language:   language,
		Filename:   header.Filename,
		Bytes:      header.Size,
		Source:     source,
	})
}
