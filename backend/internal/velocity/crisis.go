package velocity

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"sentinel-dz/backend/internal/audit"
	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/ws"
)

// crisisPlaybookID matches playbooks/coordinated_phishing_campaign.yaml. Every
// incident pulled into Crisis Mode is force-mapped to this playbook.
const crisisPlaybookID = "crisis_phishing_campaign"

// Crisis owns the side-effects of a velocity trigger: persist CrisisEvent,
// mutate affected incidents (mode=CRISIS, SLA × 3 compression, playbook swap),
// write per-incident audit chain entries, broadcast on WebSocket.
type Crisis struct {
	db    *gorm.DB
	audit *audit.Chain
	hub   *ws.Hub
}

func NewCrisis(db *gorm.DB, chain *audit.Chain, hub *ws.Hub) *Crisis {
	return &Crisis{db: db, audit: chain, hub: hub}
}

// Trigger fires Crisis Mode for a group of incidents that exceeded the
// velocity threshold. Idempotent at the call site via IsAlreadyTriggered.
func (c *Crisis) Trigger(ctx context.Context, pattern string, windowMinutes int, incidents []domain.Incident) error {
	if len(incidents) == 0 {
		return nil
	}
	incidentIDs := make([]string, 0, len(incidents))
	for _, i := range incidents {
		incidentIDs = append(incidentIDs, i.ID)
	}
	idsJSON, _ := json.Marshal(incidentIDs)

	crisis := &domain.CrisisEvent{
		ID:                uuid.NewString(),
		Pattern:           pattern,
		IncidentCount:     len(incidents),
		WindowMinutes:     windowMinutes,
		TriggeredAt:       time.Now().UTC(),
		AffectedIncidents: string(idsJSON),
		Resolved:          false,
	}
	if err := c.db.WithContext(ctx).Create(crisis).Error; err != nil {
		return err
	}

	for _, i := range incidents {
		compressed := i.SLAMinutes / 3
		if compressed < 1 {
			compressed = 1
		}
		_ = c.db.WithContext(ctx).
			Model(&domain.Incident{}).
			Where("id = ?", i.ID).
			Updates(map[string]any{
				"mode":        "CRISIS",
				"sla_minutes": compressed,
				"playbook_id": crisisPlaybookID,
			}).Error

		payload, _ := json.Marshal(map[string]any{
			"crisis_id":              crisis.ID,
			"pattern":                pattern,
			"trigger_count":          len(incidents),
			"compressed_sla_minutes": compressed,
			"original_sla_minutes":   i.SLAMinutes,
			"swapped_playbook":       crisisPlaybookID,
		})
		_, _ = c.audit.Append(ctx, i.ID, "system", "VELOCITY_TRIGGERED", payload)
	}

	c.hub.Broadcast(ws.Event{
		Type: "CRISIS_TRIGGERED",
		Data: map[string]any{
			"crisis_id":      crisis.ID,
			"pattern":        pattern,
			"incident_count": len(incidents),
			"window_minutes": windowMinutes,
			"incident_ids":   incidentIDs,
			"triggered_at":   crisis.TriggeredAt,
			"playbook_id":    crisisPlaybookID,
		},
	})

	return nil
}

// IsAlreadyTriggered prevents re-firing for the same pattern within the same
// window — otherwise every 30s poll would re-trigger as more reports arrive.
func (c *Crisis) IsAlreadyTriggered(ctx context.Context, pattern string, windowMinutes int) (bool, error) {
	cutoff := time.Now().UTC().Add(-time.Duration(windowMinutes) * time.Minute)
	var count int64
	err := c.db.WithContext(ctx).
		Model(&domain.CrisisEvent{}).
		Where("pattern = ? AND triggered_at >= ?", pattern, cutoff).
		Count(&count).Error
	return count > 0, err
}
