package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel-dz/backend/internal/ai"
	"sentinel-dz/backend/internal/audit"
	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/repo"
	"sentinel-dz/backend/internal/telegram"
	"sentinel-dz/backend/internal/ws"
)

const reportTimeout = 90 * time.Second

// ReportHandler streams the bilingual closing report (Arabic exec summary +
// French body) one chunk at a time via SSE so <StreamingReport> renders the
// text live. After the stream finishes it writes a REPORT_GENERATED audit
// event, marks the incident resolved, and broadcasts the change.
type ReportHandler struct {
	AI                *ai.Client
	Incidents         repo.IncidentRepo
	DepartmentTargets repo.DepartmentTargetRepo
	Telegram          *telegram.Bot
	Audit             *audit.Chain
	Hub               *ws.Hub
	Template          string // contents of prompts/report_template.md
}

func NewReportHandler(
	c *ai.Client,
	incidents repo.IncidentRepo,
	targets repo.DepartmentTargetRepo,
	tg *telegram.Bot,
	chain *audit.Chain,
	hub *ws.Hub,
	template string,
) *ReportHandler {
	return &ReportHandler{
		AI:                c,
		Incidents:         incidents,
		DepartmentTargets: targets,
		Telegram:          tg,
		Audit:             chain,
		Hub:               hub,
		Template:          template,
	}
}

type reportRequest struct {
	DepartmentID string `json:"department_id,omitempty"`
}

// Handle is mounted at POST /api/incident/:id/report.
//
// Response: text/event-stream with these events:
//   - meta   : incident metadata before the body starts streaming
//   - token  : one chunk of report text (one or more words)
//   - done   : final summary (total chars, status after generation)
//   - error  : fatal — stream ends after this
func (h *ReportHandler) Handle(c *gin.Context) {
	incidentID := c.Param("id")
	if incidentID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing_incident_id"})
		return
	}

	var req reportRequest
	_ = c.ShouldBindJSON(&req)

	inc, err := h.Incidents.GetByID(c.Request.Context(), incidentID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "incident_not_found", "detail": err.Error()})
		return
	}
	if req.DepartmentID != "" && req.DepartmentID != inc.DepartmentID {
		if err := h.Incidents.SetDepartment(c.Request.Context(), inc.ID, req.DepartmentID); err == nil {
			inc.DepartmentID = req.DepartmentID
		}
	}

	c.Writer.Header().Set("Content-Type", "text/event-stream")
	c.Writer.Header().Set("Cache-Control", "no-cache")
	c.Writer.Header().Set("Connection", "keep-alive")
	c.Writer.Header().Set("X-Accel-Buffering", "no")
	c.Writer.WriteHeader(http.StatusOK)

	writeSSE(c.Writer, "meta", gin.H{
		"incident_id":    inc.ID,
		"category":       inc.Category,
		"severity":       inc.Severity,
		"title_fr":       inc.TitleFr,
		"title_ar":       inc.TitleAr,
		"playbook_id":    inc.PlaybookID,
		"department_id":  inc.DepartmentID,
		"loi_18_07":      inc.Loi1807Triggered,
		"language_order": []string{"ar", "fr"},
	})

	ctx, cancel := context.WithTimeout(c.Request.Context(), reportTimeout)
	defer cancel()

	prompt := buildReportPrompt(inc)

	var collected strings.Builder
	onToken := func(t string) {
		collected.WriteString(t)
		writeSSE(c.Writer, "token", gin.H{"text": t})
	}

	if err := h.AI.ChatStream(ctx, h.Template, prompt, onToken); err != nil {
		writeSSE(c.Writer, "error", gin.H{"error": err.Error()})
		return
	}

	// Persist the closure side-effects only after the full body streamed OK.
	bgCtx := context.Background()
	payload, _ := json.Marshal(map[string]any{
		"report_chars": collected.Len(),
		"language":     "fr+ar",
		"playbook":     inc.PlaybookID,
	})
	if _, err := h.Audit.Append(bgCtx, inc.ID, "system", "REPORT_GENERATED", payload); err != nil {
		writeSSE(c.Writer, "error", gin.H{"error": "audit_append_failed: " + err.Error()})
		return
	}
	h.notifyDepartment(bgCtx, inc, collected.Len())
	resolvedNow := false
	if inc.Status != domain.StatusResolved {
		if err := h.Incidents.MarkResolved(bgCtx, inc.ID); err == nil {
			resolvedNow = true
			_, _ = h.Audit.Append(bgCtx, inc.ID, "system", "CLOSED", []byte(`{"by":"report_generation"}`))
		}
	}

	h.Hub.Broadcast(ws.Event{
		Type: "REPORT_GENERATED",
		Data: gin.H{
			"incident_id":  inc.ID,
			"chars":        collected.Len(),
			"resolved_now": resolvedNow,
		},
	})

	writeSSE(c.Writer, "done", gin.H{
		"chars":        collected.Len(),
		"resolved_now": resolvedNow,
	})
}

func (h *ReportHandler) notifyDepartment(ctx context.Context, inc *domain.Incident, reportChars int) {
	if inc.DepartmentID == "" {
		return
	}
	targets, err := h.DepartmentTargets.ListByDepartment(ctx, inc.DepartmentID)
	if err != nil || len(targets) == 0 {
		h.Hub.Broadcast(ws.Event{
			Type: "DEPARTMENT_NOTIFICATION_PENDING",
			Data: gin.H{"incident_id": inc.ID, "department_id": inc.DepartmentID, "reason": "no_targets"},
		})
		return
	}
	message := fmt.Sprintf("Department notice: incident %s is ready. Category=%s Severity=%s ReportChars=%d", inc.ID, inc.Category, inc.Severity, reportChars)
	for _, target := range targets {
		switch strings.ToUpper(target.Channel) {
		case "TELEGRAM":
			chatID, err := strconv.ParseInt(strings.TrimSpace(target.Target), 10, 64)
			if err != nil || h.Telegram == nil {
				continue
			}
			_ = h.Telegram.SendText(chatID, message)
		}
	}
	h.Hub.Broadcast(ws.Event{
		Type: "DEPARTMENT_NOTIFIED",
		Data: gin.H{
			"incident_id":   inc.ID,
			"department_id": inc.DepartmentID,
			"targets":       len(targets),
		},
	})
}

// buildReportPrompt renders the per-incident user prompt the LLM receives.
// All persisted JSON fields (workflow, escalation, regulatory) are included
// raw so the model can quote exact step text without hallucinating.
func buildReportPrompt(inc *domain.Incident) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Données de l'incident à clôturer:\n\n")
	fmt.Fprintf(&b, "Identifiant: %s\n", inc.ID)
	fmt.Fprintf(&b, "Catégorie: %s\n", inc.Category)
	fmt.Fprintf(&b, "Sévérité: %s\n", inc.Severity)
	fmt.Fprintf(&b, "Canal: %s\n", inc.Channel)
	fmt.Fprintf(&b, "Titre FR: %s\n", inc.TitleFr)
	fmt.Fprintf(&b, "Titre AR: %s\n", inc.TitleAr)
	fmt.Fprintf(&b, "Résumé FR: %s\n", inc.SummaryFr)
	fmt.Fprintf(&b, "Résumé AR: %s\n", inc.SummaryAr)
	if inc.AffectedAssetID != "" {
		fmt.Fprintf(&b, "Compte/appareil affecté: %s\n", inc.AffectedAssetID)
	}
	if inc.DepartmentID != "" {
		fmt.Fprintf(&b, "Département cible: %s\n", inc.DepartmentID)
	}
	if inc.AffectedUserEmail != "" {
		fmt.Fprintf(&b, "Email du compte: %s\n", inc.AffectedUserEmail)
	}
	if inc.MatchedCampaign != "" {
		fmt.Fprintf(&b, "Campagne identifiée: %s\n", inc.MatchedCampaign)
	}
	fmt.Fprintf(&b, "Playbook appliqué: %s\n", inc.PlaybookID)
	fmt.Fprintf(&b, "Workflow exécuté (JSON): %s\n", inc.WorkflowSteps)
	fmt.Fprintf(&b, "Chaîne d'escalade (JSON): %s\n", inc.EscalationChain)
	fmt.Fprintf(&b, "Références réglementaires (JSON): %s\n", inc.RegulatoryRefs)
	if inc.Loi1807Triggered {
		fmt.Fprintf(&b, "Loi 18-07 déclenchée: oui (deadline 72h depuis création)\n")
	}
	if inc.GracePeriodFlag {
		fmt.Fprintf(&b, "Délai de grâce: oui — auto-signalement dans la fenêtre de 10 min\n")
	}
	fmt.Fprintf(&b, "Créé le: %s\n", inc.CreatedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "Confiance IA primaire: %d / 100\n", inc.Confidence)
	if inc.AIDisagreement {
		b.WriteString("Note: désaccord entre IA primaire et auditeur (visible dans la Boîte Noire).\n")
	}
	if inc.InjectionDetected {
		b.WriteString("Note: tentative d'injection adversariale détectée et neutralisée à l'intake.\n")
	}
	b.WriteString("\nGénère le rapport complet en respectant le format obligatoire (résumé arabe en premier, puis 6 sections françaises numérotées).")
	return b.String()
}
