package threats

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"sentinel-dz/backend/internal/ai"
	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/ws"
)

const phishingPrompt = `You are a cybersecurity analyst specializing in phishing detection.
Analyze the following message for phishing indicators.

Return ONLY valid JSON (no markdown, no extra text):
{
  "is_threat": true/false,
  "confidence": 0-100,
  "reason": "brief explanation"
}`

// PhishingDetectionResult is the AI response shape
type PhishingDetectionResult struct {
	IsThreat   bool   `json:"is_threat"`
	Confidence int    `json:"confidence"`
	Reason     string `json:"reason"`
}

// PhishingScanner monitors emails and WhatsApp messages
type PhishingScanner struct {
	db       *gorm.DB
	aiClient *ai.Client
	hub      *ws.Hub
}

func NewPhishingScanner(db *gorm.DB, aiClient *ai.Client, hub *ws.Hub) *PhishingScanner {
	return &PhishingScanner{db: db, aiClient: aiClient, hub: hub}
}

// AnalyzeMessage sends a message to Gemini for phishing analysis
func (ps *PhishingScanner) AnalyzeMessage(ctx context.Context, source, sender, messageText string) (*domain.PhishingScan, error) {
	// Call Gemini to analyze
	userPrompt := fmt.Sprintf("Sender: %s\nMessage:\n%s", sender, messageText)

	resp, err := ps.aiClient.ChatJSON(ctx, phishingPrompt, userPrompt)
	if err != nil {
		log.Printf("phishing: gemini call failed: %v", err)
		return nil, err
	}

	var result PhishingDetectionResult
	if err := json.Unmarshal(resp, &result); err != nil {
		log.Printf("phishing: unmarshal result: %v", err)
		return nil, err
	}

	// Create scan record
	scan := &domain.PhishingScan{
		ID:          uuid.NewString(),
		Source:      source,
		Sender:      sender,
		MessageText: messageText,
		IsThreat:    result.IsThreat,
		Confidence:  result.Confidence,
		AIReason:    result.Reason,
		ScannedAt:   time.Now().UTC(),
	}

	// If threat detected, create incident
	if result.IsThreat && result.Confidence > 60 {
		inc := &domain.Incident{
			ID:                "INC-" + uuid.NewString()[:8],
			Channel:           domain.ChannelAutoScan,
			Category:          domain.CategoryPhishing,
			Severity:          domain.SeverityP2,
			TitleFr:           fmt.Sprintf("Tentative de phishing détectée - %s", source),
			TitleAr:           fmt.Sprintf("محاولة تصيد احتيالي مكتشفة - %s", source),
			SummaryFr:         fmt.Sprintf("Message de %s via %s marqué comme phishing (confiance: %d%%)", sender, source, result.Confidence),
			SummaryAr:         fmt.Sprintf("رسالة من %s عبر %s تم تحديدها كتصيد احتيالي (ثقة: %d%%)", sender, source, result.Confidence),
			AffectedUserEmail: sender,
			Status:            domain.StatusAutoQuarantined,
			Confidence:        result.Confidence,
			CreatedAt:         time.Now().UTC(),
		}

		if err := ps.db.Create(inc).Error; err != nil {
			log.Printf("phishing: create incident: %v", err)
		} else {
			scan.IncidentID = inc.ID
			// Broadcast to WebSocket
			ps.hub.Broadcast(ws.Event{
				Type: "PHISHING_DETECTED",
				Data: map[string]interface{}{
					"incident_id": inc.ID,
					"source":      source,
					"sender":      sender,
					"confidence":  result.Confidence,
					"reason":      result.Reason,
				},
			})
		}
	}

	// Persist scan record
	if err := ps.db.Create(scan).Error; err != nil {
		log.Printf("phishing: persist scan: %v", err)
	}

	return scan, nil
}

// HandleWhatsAppWebhook processes incoming WhatsApp messages
// Expected POST to /webhooks/whatsapp with Twilio payload
func (ps *PhishingScanner) HandleWhatsAppWebhook(ctx context.Context, senderPhone, messageBody string) error {
	return ps.analyzeMessageAsync(ctx, "WhatsApp", senderPhone, messageBody)
}

// HandleEmailWebhook processes incoming emails (called by an IMAP poller)
func (ps *PhishingScanner) HandleEmailWebhook(ctx context.Context, senderEmail, subject, body string) error {
	fullText := fmt.Sprintf("Subject: %s\nBody: %s", subject, body)
	return ps.analyzeMessageAsync(ctx, "Email", senderEmail, fullText)
}

// analyzeMessageAsync queues analysis (in production, use a task queue)
func (ps *PhishingScanner) analyzeMessageAsync(ctx context.Context, source, sender, text string) error {
	go func() {
		_, _ = ps.AnalyzeMessage(context.Background(), source, sender, text)
	}()
	return nil
}
