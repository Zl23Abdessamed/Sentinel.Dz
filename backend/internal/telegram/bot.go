package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"sync"
	"time"

	tgbotapi "github.com/go-telegram-bot-api/telegram-bot-api/v5"
)

type SessionState struct {
	OriginalText string
	Questions    []string
}

// Bot is a thin Telegram long-polling bot. Voice notes get downloaded,
// pushed through /api/transcribe, then fed to /api/intake with channel=TELEGRAM.
// Plain text messages skip the transcribe step.
type Bot struct {
	api      *tgbotapi.BotAPI
	apiBase  string // e.g. "http://localhost:8080" — internal HTTP target for intake/transcribe
	hc       *http.Client
	sessions map[int64]*SessionState
	mu       sync.Mutex
}

// New returns nil if token is empty (intentional — caller skips bot startup
// when TELEGRAM_BOT_TOKEN is unset, so the demo doesn't crash without one).
func New(token, apiBase string) (*Bot, error) {
	if token == "" {
		return nil, nil
	}
	api, err := tgbotapi.NewBotAPI(token)
	if err != nil {
		return nil, err
	}
	return &Bot{
		api:      api,
		apiBase:  apiBase,
		hc:       &http.Client{Timeout: 60 * time.Second},
		sessions: make(map[int64]*SessionState),
	}, nil
}

// Run starts the long-polling loop. Cancel ctx to stop.
func (b *Bot) Run(ctx context.Context) {
	if b == nil || b.api == nil {
		log.Printf("telegram: not configured (TELEGRAM_BOT_TOKEN empty) — bot disabled")
		return
	}
	log.Printf("telegram: bot @%s starting", b.api.Self.UserName)
	cfg := tgbotapi.NewUpdate(0)
	cfg.Timeout = 30
	updates := b.api.GetUpdatesChan(cfg)

	for {
		select {
		case <-ctx.Done():
			b.api.StopReceivingUpdates()
			return
		case u := <-updates:
			if u.Message == nil {
				continue
			}
			go b.handleMessage(ctx, u.Message)
		}
	}
}

func (b *Bot) handleMessage(ctx context.Context, msg *tgbotapi.Message) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("telegram handler panic: %v", r)
		}
	}()

	reporterID := fmt.Sprintf("tg-%d", msg.From.ID)

	var text string
	if msg.Voice != nil {
		t, err := b.transcribeVoice(ctx, msg.Voice.FileID)
		if err != nil {
			b.reply(msg, "Transcription error: "+err.Error())
			return
		}
		text = t
	} else if msg.Text != "" {
		text = msg.Text
	} else {
		b.reply(msg, "Send a text message or voice note describing the incident.")
		return
	}

	b.mu.Lock()
	session, exists := b.sessions[msg.From.ID]
	if exists {
		// Append user answer to previous context
		text = session.OriginalText + "\n[User Clarification]: " + text
		delete(b.sessions, msg.From.ID) // Clear the session since we are resubmitting
	}
	b.mu.Unlock()

	intakeResp, err := b.callIntake(ctx, text, reporterID)
	if err != nil {
		b.reply(msg, "Processing error: "+err.Error())
		return
	}

	if intakeResp.NeedsClarification && len(intakeResp.ClarifyingQuestions) > 0 {
		b.mu.Lock()
		b.sessions[msg.From.ID] = &SessionState{
			OriginalText: text,
			Questions:    intakeResp.ClarifyingQuestions,
		}
		b.mu.Unlock()
		// Ask the first clarifying question
		b.reply(msg, "Clarification Needed:\n"+intakeResp.ClarifyingQuestions[0])
		return
	}

	reply := fmt.Sprintf(
		"Report logged.\n\nID: %s\nCategory: %s · Severity: %s\nSLA: %d min\n\nSummary: %s",
		intakeResp.IncidentID,
		intakeResp.Category,
		intakeResp.Severity,
		intakeResp.SLAMinutes,
		intakeResp.SummaryFr,
	)
	b.reply(msg, reply)
}

func (b *Bot) reply(msg *tgbotapi.Message, text string) {
	r := tgbotapi.NewMessage(msg.Chat.ID, text)
	r.ReplyToMessageID = msg.MessageID
	if _, err := b.api.Send(r); err != nil {
		log.Printf("telegram reply: %v", err)
	}
}

// SendText delivers a plain text notification to a Telegram chat ID.
func (b *Bot) SendText(chatID int64, text string) error {
	if b == nil || b.api == nil {
		return nil
	}
	msg := tgbotapi.NewMessage(chatID, text)
	_, err := b.api.Send(msg)
	return err
}

type intakeReply struct {
	IncidentID          string `json:"-"`
	Category            string
	Severity            string
	SLAMinutes          int
	SummaryFr           string
	NeedsClarification  bool     `json:"needs_clarification"`
	ClarifyingQuestions []string `json:"clarifying_questions"`
}

func (b *Bot) callIntake(ctx context.Context, text, reporterID string) (*intakeReply, error) {
	body, _ := json.Marshal(map[string]any{
		"text":        text,
		"reporter_id": reporterID,
		"channel":     "TELEGRAM",
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b.apiBase+"/api/intake", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("intake %d: %s", resp.StatusCode, string(raw))
	}
	var parsed struct {
		Incident struct {
			ID         string `json:"id"`
			Category   string `json:"category"`
			Severity   string `json:"severity"`
			SLAMinutes int    `json:"sla_minutes"`
			SummaryFr  string `json:"summary_fr"`
		} `json:"incident"`
		NeedsClarification  bool     `json:"needs_clarification"`
		ClarifyingQuestions []string `json:"clarifying_questions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	return &intakeReply{
		IncidentID:          parsed.Incident.ID,
		Category:            parsed.Incident.Category,
		Severity:            parsed.Incident.Severity,
		SLAMinutes:          parsed.Incident.SLAMinutes,
		SummaryFr:           parsed.Incident.SummaryFr,
		NeedsClarification:  parsed.NeedsClarification,
		ClarifyingQuestions: parsed.ClarifyingQuestions,
	}, nil
}

func (b *Bot) transcribeVoice(ctx context.Context, fileID string) (string, error) {
	fileURL, err := b.api.GetFileDirectURL(fileID)
	if err != nil {
		return "", fmt.Errorf("get file url: %w", err)
	}
	dl, err := b.hc.Get(fileURL)
	if err != nil {
		return "", fmt.Errorf("download voice: %w", err)
	}
	defer dl.Body.Close()
	audioBytes, err := io.ReadAll(dl.Body)
	if err != nil {
		return "", fmt.Errorf("read voice: %w", err)
	}

	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	fw, _ := w.CreateFormFile("file", "voice.ogg")
	fw.Write(audioBytes)
	w.WriteField("language", "ar")
	w.Close()

	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b.apiBase+"/api/transcribe", &buf)
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := b.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("transcribe %d: %s", resp.StatusCode, string(raw))
	}
	var parsed struct {
		Transcript string `json:"transcript"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", err
	}
	return parsed.Transcript, nil
}
