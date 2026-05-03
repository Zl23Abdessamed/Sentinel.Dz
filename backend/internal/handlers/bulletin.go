package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel-dz/backend/internal/ai"
	"sentinel-dz/backend/internal/audit"
	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/repo"
)

const bulletinTimeout = 90 * time.Second

// BulletinHandler streams the weekly SENTINEL.DZ bulletin via SSE. Same shape
// as ReportHandler — different prompt + a stats prelude built from the last
// 7 days of incidents so the model has real numbers to anchor on.
type BulletinHandler struct {
	AI        *ai.Client
	Incidents repo.IncidentRepo
	Audit     *audit.Chain
	Template  string
}

func NewBulletinHandler(c *ai.Client, incidents repo.IncidentRepo, chain *audit.Chain, template string) *BulletinHandler {
	return &BulletinHandler{AI: c, Incidents: incidents, Audit: chain, Template: template}
}

// Handle answers POST /api/bulletin (SSE stream of the weekly digest).
func (h *BulletinHandler) Handle(c *gin.Context) {
	c.Writer.Header().Set("Content-Type", "text/event-stream")
	c.Writer.Header().Set("Cache-Control", "no-cache")
	c.Writer.Header().Set("Connection", "keep-alive")
	c.Writer.Header().Set("X-Accel-Buffering", "no")
	c.Writer.WriteHeader(http.StatusOK)

	ctx, cancel := context.WithTimeout(c.Request.Context(), bulletinTimeout)
	defer cancel()

	stats := h.gatherWeekStats(ctx)
	writeSSE(c.Writer, "meta", gin.H{
		"week":     time.Now().UTC().Format("2006-W02"),
		"stats":    stats,
		"language_order": []string{"ar", "fr"},
	})

	user := buildBulletinPrompt(stats)

	var collected strings.Builder
	onToken := func(t string) {
		collected.WriteString(t)
		writeSSE(c.Writer, "token", gin.H{"text": t})
	}

	if err := h.AI.ChatStream(ctx, h.Template, user, onToken); err != nil {
		writeSSE(c.Writer, "error", gin.H{"error": err.Error()})
		return
	}

	bg := context.Background()
	payload, _ := json.Marshal(map[string]any{
		"chars":  collected.Len(),
		"week":   time.Now().UTC().Format("2006-W02"),
		"stats":  stats,
	})
	// Use a synthetic incident_id since bulletins are a global event, not tied
	// to a single incident. The chain still links to genesis on first emit.
	_, _ = h.Audit.Append(bg, "BULLETIN-"+time.Now().UTC().Format("2006W02"), "system", "BULLETIN_GENERATED", payload)

	writeSSE(c.Writer, "done", gin.H{"chars": collected.Len()})
}

type weekStats struct {
	Total       int            `json:"total_incidents"`
	BySeverity  map[string]int `json:"by_severity"`
	ByCategory  map[string]int `json:"by_category"`
	Resolved    int            `json:"resolved_count"`
	Crisis      int            `json:"crisis_mode_count"`
	TopCampaign string         `json:"top_campaign"`
}

func (h *BulletinHandler) gatherWeekStats(ctx context.Context) weekStats {
	out := weekStats{BySeverity: map[string]int{}, ByCategory: map[string]int{}}
	incidents, err := h.Incidents.List(ctx, 1000)
	if err != nil {
		return out
	}
	cutoff := time.Now().UTC().Add(-7 * 24 * time.Hour)
	campaignCount := map[string]int{}
	for _, i := range incidents {
		if i.CreatedAt.Before(cutoff) {
			continue
		}
		out.Total++
		out.BySeverity[string(i.Severity)]++
		out.ByCategory[string(i.Category)]++
		if i.Status == domain.StatusResolved {
			out.Resolved++
		}
		if i.Mode == "CRISIS" {
			out.Crisis++
		}
		if i.MatchedCampaign != "" {
			campaignCount[i.MatchedCampaign]++
		}
	}
	maxN := 0
	for c, n := range campaignCount {
		if n > maxN {
			maxN = n
			out.TopCampaign = c
		}
	}
	return out
}

func buildBulletinPrompt(s weekStats) string {
	statsJSON, _ := json.Marshal(s)
	return fmt.Sprintf(`Bulletin hebdomadaire SENTINEL.DZ à générer pour la semaine ISO %s.

Statistiques agrégées des 7 derniers jours (anonymisées):
%s

Génère le bulletin complet en français formel + titre arabe, en respectant le format obligatoire (5 sections numérotées, signature finale).`,
		time.Now().UTC().Format("2006-W02"), string(statsJSON))
}
