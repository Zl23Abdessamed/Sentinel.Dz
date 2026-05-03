package velocity

import (
	"context"
	"log"
	"time"

	"gorm.io/gorm"

	"sentinel-dz/backend/internal/domain"
)

const (
	DefaultWindowMinutes = 5
	DefaultThreshold     = 15
	DefaultPollInterval  = 10 * time.Second
)

// Monitor is the background detector that fires Crisis Mode when too many
// similar incidents land in a short window. Spec §6.10: "15+ similar incidents
// in 5 minutes" is the demo's named kill move at 1:50 of the live pitch.
//
// Org scoping: when OrganizationID is non-empty the monitor only considers
// incidents belonging to that organisation. This allows each tenant's velocity
// threshold to be evaluated independently so a large org's incident storm
// cannot accidentally trigger Crisis Mode for a smaller co-tenant.
// Leave OrganizationID empty to monitor all organisations (ADMIN / SOC-wide).
type Monitor struct {
	db             *gorm.DB
	crisis         *Crisis
	threshold      int
	windowMinutes  int
	pollInterval   time.Duration
	OrganizationID string // empty → cross-org (admin/SOC); set → single-org
}

func NewMonitor(db *gorm.DB, crisis *Crisis, threshold, windowMinutes int) *Monitor {
	if threshold <= 0 {
		threshold = DefaultThreshold
	}
	if windowMinutes <= 0 {
		windowMinutes = DefaultWindowMinutes
	}
	return &Monitor{
		db:            db,
		crisis:        crisis,
		threshold:     threshold,
		windowMinutes: windowMinutes,
		pollInterval:  DefaultPollInterval,
	}
}

// NewOrgMonitor is like NewMonitor but scoped to a single organisation.
// Use this when you want per-tenant velocity thresholds evaluated separately.
func NewOrgMonitor(db *gorm.DB, crisis *Crisis, threshold, windowMinutes int, organizationID string) *Monitor {
	m := NewMonitor(db, crisis, threshold, windowMinutes)
	m.OrganizationID = organizationID
	return m
}

// Run starts the background polling loop. Cancel ctx to stop it gracefully.
func (m *Monitor) Run(ctx context.Context) {
	log.Printf("velocity monitor: threshold=%d in %dmin, poll=%s, org=%q",
		m.threshold, m.windowMinutes, m.pollInterval, m.OrganizationID)
	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()

	if err := m.scan(ctx); err != nil {
		log.Printf("velocity initial scan: %v", err)
	}
	for {
		select {
		case <-ctx.Done():
			log.Printf("velocity monitor stopping: %v", ctx.Err())
			return
		case <-ticker.C:
			if err := m.scan(ctx); err != nil {
				log.Printf("velocity scan: %v", err)
			}
		}
	}
}

// ScanNow forces an immediate scan — handy for tests and the demo "trigger
// crisis live" button.
func (m *Monitor) ScanNow(ctx context.Context) error {
	return m.scan(ctx)
}

// scan groups recent non-CRISIS incidents by (category, matched_campaign) and
// triggers crisis mode for any group meeting the threshold.
// When m.OrganizationID is set only incidents from that org are considered.
func (m *Monitor) scan(ctx context.Context) error {
	cutoff := time.Now().UTC().Add(-time.Duration(m.windowMinutes) * time.Minute)

	q := m.db.WithContext(ctx).
		Where("created_at >= ? AND mode != ?", cutoff, "CRISIS")

	// Org scoping: restrict to the configured tenant when set.
	if m.OrganizationID != "" {
		q = q.Where("organization_id = ?", m.OrganizationID)
	}

	var incidents []domain.Incident
	if err := q.Find(&incidents).Error; err != nil {
		return err
	}

	type key struct {
		Category string
		Campaign string
	}
	groups := map[key][]domain.Incident{}
	for _, i := range incidents {
		if i.MatchedCampaign == "" {
			continue // no campaign attribution → can't cluster
		}
		k := key{Category: string(i.Category), Campaign: i.MatchedCampaign}
		groups[k] = append(groups[k], i)
	}

	for k, g := range groups {
		if len(g) < m.threshold {
			continue
		}
		// Embed org in the dedup pattern so cross-org and per-org monitors
		// do not interfere with each other's dedup windows.
		orgTag := m.OrganizationID
		if orgTag == "" {
			orgTag = "global"
		}
		pattern := orgTag + "::" + k.Category + " :: " + k.Campaign
		triggered, err := m.crisis.IsAlreadyTriggered(ctx, pattern, m.windowMinutes)
		if err != nil {
			log.Printf("velocity dedup check (%s): %v", pattern, err)
			continue
		}
		if triggered {
			continue
		}
		log.Printf("velocity: TRIGGER %s — %d incidents in %dmin", pattern, len(g), m.windowMinutes)
		if err := m.crisis.Trigger(ctx, pattern, m.windowMinutes, g); err != nil {
			log.Printf("velocity trigger (%s): %v", pattern, err)
		}
	}
	return nil
}