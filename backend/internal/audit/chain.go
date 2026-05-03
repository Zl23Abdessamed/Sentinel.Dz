package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"sentinel-dz/backend/internal/domain"
)

// Chain is the SHA-256 tamper-evident audit log (the "Boîte Noire"). Every
// state change writes one event whose hash links to the prior event for the
// same incident, allowing single-pass integrity verification.
type Chain struct {
	db          *gorm.DB
	genesisHash string
}

func NewChain(db *gorm.DB, genesis string) *Chain {
	if genesis == "" {
		genesis = "genesis-sentinel-dz-2026"
	}
	return &Chain{db: db, genesisHash: genesis}
}

// Append computes hash = sha256(prevHash + JSON({action, payload, timestamp,
// actor_id_hash})) and stores the event. Returns the persisted event so the
// caller can surface its ID/hash in the response if needed.
func (c *Chain) Append(ctx context.Context, incidentID, actorHash, action string, payload []byte) (*domain.AuditEvent, error) {
	if incidentID == "" || actorHash == "" || action == "" {
		return nil, errors.New("audit append: missing required field")
	}

	prevHash := c.genesisHash
	var last domain.AuditEvent
	err := c.db.WithContext(ctx).
		Where("incident_id = ?", incidentID).
		Order("created_at DESC").
		Limit(1).
		First(&last).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("audit append: lookup prev: %w", err)
	}
	if err == nil {
		prevHash = last.Hash
	}

	now := time.Now().UTC()
	body, _ := json.Marshal(map[string]any{
		"action":        action,
		"payload":       json.RawMessage(payload),
		"timestamp":     now.Format(time.RFC3339Nano),
		"actor_id_hash": actorHash,
	})
	sum := sha256.Sum256([]byte(prevHash + string(body)))
	hash := hex.EncodeToString(sum[:])

	ev := domain.AuditEvent{
		ID:          uuid.NewString(),
		IncidentID:  incidentID,
		ActorIDHash: actorHash,
		Action:      action,
		Payload:     string(payload),
		PrevHash:    prevHash,
		Hash:        hash,
		CreatedAt:   now,
	}
	if err := c.db.WithContext(ctx).Create(&ev).Error; err != nil {
		return nil, fmt.Errorf("audit append: persist: %w", err)
	}
	return &ev, nil
}

// GenesisHash returns the genesis (anchor) hash so callers can include it in
// exports for off-chain verification.
func (c *Chain) GenesisHash() string {
	return c.genesisHash
}

// ListFilter narrows GET /api/blackbox queries. Defaults: limit=100 (max 1000),
// order=desc.
type ListFilter struct {
	IncidentID string
	Action     string
	SinceISO   string
	Limit      int
	Order      string // "asc" | "desc"
}

// List returns audit events matching the filter, ordered by created_at.
func (c *Chain) List(ctx context.Context, f ListFilter) ([]domain.AuditEvent, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	q := c.db.WithContext(ctx).Model(&domain.AuditEvent{})
	if f.IncidentID != "" {
		q = q.Where("incident_id = ?", f.IncidentID)
	}
	if f.Action != "" {
		q = q.Where("action = ?", f.Action)
	}
	if f.SinceISO != "" {
		if t, err := time.Parse(time.RFC3339, f.SinceISO); err == nil {
			q = q.Where("created_at >= ?", t)
		}
	}
	if strings.ToLower(f.Order) == "asc" {
		q = q.Order("created_at ASC")
	} else {
		q = q.Order("created_at DESC")
	}
	q = q.Limit(f.Limit)
	var out []domain.AuditEvent
	return out, q.Find(&out).Error
}

// IncidentIDs returns the distinct incident IDs that appear in the audit log.
// Used by /verify (no incident_id arg) and /export to iterate every chain.
func (c *Chain) IncidentIDs(ctx context.Context) ([]string, error) {
	var ids []string
	err := c.db.WithContext(ctx).
		Model(&domain.AuditEvent{}).
		Distinct("incident_id").
		Pluck("incident_id", &ids).Error
	return ids, err
}

// Stats returns global counters for /healthz and the dashboard footer.
type Stats struct {
	EventCount    int64 `json:"event_count"`
	IncidentCount int64 `json:"incident_count"`
}

func (c *Chain) Stats(ctx context.Context) (Stats, error) {
	var s Stats
	if err := c.db.WithContext(ctx).Model(&domain.AuditEvent{}).Count(&s.EventCount).Error; err != nil {
		return s, err
	}
	if err := c.db.WithContext(ctx).
		Model(&domain.AuditEvent{}).
		Distinct("incident_id").
		Count(&s.IncidentCount).Error; err != nil {
		return s, err
	}
	return s, nil
}

// Verify re-runs the chain for one incident. Returns (ok, eventCount, err).
// Used by GET /api/blackbox/verify.
func (c *Chain) Verify(ctx context.Context, incidentID string) (bool, int, error) {
	var events []domain.AuditEvent
	if err := c.db.WithContext(ctx).
		Where("incident_id = ?", incidentID).
		Order("created_at ASC").
		Find(&events).Error; err != nil {
		return false, 0, err
	}
	prev := c.genesisHash
	for i, ev := range events {
		body, _ := json.Marshal(map[string]any{
			"action":        ev.Action,
			"payload":       json.RawMessage([]byte(ev.Payload)),
			"timestamp":     ev.CreatedAt.UTC().Format(time.RFC3339Nano),
			"actor_id_hash": ev.ActorIDHash,
		})
		sum := sha256.Sum256([]byte(prev + string(body)))
		if hex.EncodeToString(sum[:]) != ev.Hash {
			return false, i, nil
		}
		prev = ev.Hash
	}
	return true, len(events), nil
}
