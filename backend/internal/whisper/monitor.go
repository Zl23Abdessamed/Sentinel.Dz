package whisper

import (
	"context"
	"log"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"sentinel-dz/backend/internal/audit"
	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/repo"
)

const (
	DefaultPollInterval = 60 * time.Second
	WindowDuration      = 48 * time.Hour
)

// Monitor handles two responsibilities for Whisper Mode:
//  1. Auto-create a 48h WhisperMonitoringWindow for any new incident with
//     category=WHISPER that doesn't have one yet (decoupled from intake.go).
//  2. Auto-archive expired windows + their underlying incidents.
type Monitor struct {
	db        *gorm.DB
	whispers  repo.WhisperRepo
	incidents repo.IncidentRepo
	audit     *audit.Chain
	interval  time.Duration
}

func NewMonitor(db *gorm.DB, w repo.WhisperRepo, inc repo.IncidentRepo, ch *audit.Chain) *Monitor {
	return &Monitor{
		db:        db,
		whispers:  w,
		incidents: inc,
		audit:     ch,
		interval:  DefaultPollInterval,
	}
}

func (m *Monitor) Run(ctx context.Context) {
	log.Printf("whisper monitor: poll=%s, window=%s", m.interval, WindowDuration)
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	if err := m.tick(ctx); err != nil {
		log.Printf("whisper initial tick: %v", err)
	}
	for {
		select {
		case <-ctx.Done():
			log.Printf("whisper monitor stopping: %v", ctx.Err())
			return
		case <-ticker.C:
			if err := m.tick(ctx); err != nil {
				log.Printf("whisper tick: %v", err)
			}
		}
	}
}

func (m *Monitor) tick(ctx context.Context) error {
	if err := m.createMissingWindows(ctx); err != nil {
		return err
	}
	return m.expireOldWindows(ctx)
}

// createMissingWindows finds WHISPER incidents from the last 24h that don't
// have a corresponding monitoring window yet and creates one.
func (m *Monitor) createMissingWindows(ctx context.Context) error {
	var orphans []domain.Incident
	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	if err := m.db.WithContext(ctx).
		Where("category = ? AND created_at >= ?", domain.CategoryWhisper, cutoff).
		Find(&orphans).Error; err != nil {
		return err
	}

	for _, inc := range orphans {
		var existing int64
		if err := m.db.WithContext(ctx).
			Model(&domain.WhisperMonitoringWindow{}).
			Where("incident_id = ?", inc.ID).
			Count(&existing).Error; err != nil {
			continue
		}
		if existing > 0 {
			continue
		}

		// Best-effort department extraction from summary or affected_asset_id.
		// In the demo the field is usually empty — that's fine, the window
		// monitors the whole institution.
		dept := strings.TrimSpace(inc.AffectedAssetID)
		w := &domain.WhisperMonitoringWindow{
			ID:                 uuid.NewString(),
			IncidentID:         inc.ID,
			Department:         dept,
			InstitutionID:      "",
			OpenedAt:           time.Now().UTC(),
			ExpiresAt:          time.Now().UTC().Add(WindowDuration),
			Status:             "ACTIVE",
			CorrelatingSignals: "[]",
		}
		if err := m.whispers.CreateWindow(ctx, w); err != nil {
			log.Printf("whisper: create window for %s: %v", inc.ID, err)
			continue
		}
		_, _ = m.audit.Append(ctx, inc.ID, "system", "WHISPER_WINDOW_OPENED",
			[]byte(`{"window_duration_hours":48}`))
	}
	return nil
}

func (m *Monitor) expireOldWindows(ctx context.Context) error {
	expired, err := m.whispers.ListExpiredWindows(ctx, time.Now().UTC())
	if err != nil {
		return err
	}
	for _, w := range expired {
		if err := m.whispers.UpdateStatus(ctx, w.ID, "EXPIRED"); err != nil {
			log.Printf("whisper: expire %s: %v", w.ID, err)
			continue
		}
		_ = m.incidents.UpdateStatus(ctx, w.IncidentID, domain.StatusArchived)
		_, _ = m.audit.Append(ctx, w.IncidentID, "system", "WHISPER_WINDOW_EXPIRED",
			[]byte(`{"reason":"48h_no_correlation"}`))
	}
	return nil
}
