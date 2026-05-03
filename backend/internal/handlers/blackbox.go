package handlers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"sentinel-dz/backend/internal/audit"
	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/repo"
)

// BlackboxHandler exposes the SHA-256 audit chain ("Boîte Noire" — spec §6.16):
//
//   GET /api/blackbox          — list events with filters
//   GET /api/blackbox/verify   — re-hash and confirm chain integrity
//   GET /api/blackbox/export   — ASSI-formatted dump of every incident + chain
type BlackboxHandler struct {
	Chain     *audit.Chain
	Incidents repo.IncidentRepo
}

func NewBlackboxHandler(c *audit.Chain, incidents repo.IncidentRepo) *BlackboxHandler {
	return &BlackboxHandler{Chain: c, Incidents: incidents}
}

// List answers GET /api/blackbox?incident_id=&action=&since=&order=&limit=
func (h *BlackboxHandler) List(c *gin.Context) {
	filter := audit.ListFilter{
		IncidentID: c.Query("incident_id"),
		Action:     c.Query("action"),
		SinceISO:   c.Query("since"),
		Order:      c.DefaultQuery("order", "desc"),
	}
	if l := c.Query("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil {
			filter.Limit = n
		}
	}
	events, err := h.Chain.List(c.Request.Context(), filter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed", "detail": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"count":  len(events),
		"events": events,
		"filter": filter,
	})
}

// Verify answers GET /api/blackbox/verify[?incident_id=...]
// With incident_id  → verify just that chain.
// Without          → verify every chain in the DB and aggregate.
func (h *BlackboxHandler) Verify(c *gin.Context) {
	if id := c.Query("incident_id"); id != "" {
		ok, count, err := h.Chain.Verify(c.Request.Context(), id)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "verify_failed", "detail": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{
			"ok":          ok,
			"incident_id": id,
			"event_count": count,
			"verified_at": time.Now().UTC().Format(time.RFC3339Nano),
		})
		return
	}

	ids, err := h.Chain.IncidentIDs(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "incident_ids_failed", "detail": err.Error()})
		return
	}
	type result struct {
		IncidentID string `json:"incident_id"`
		OK         bool   `json:"ok"`
		EventCount int    `json:"event_count"`
	}
	results := make([]result, 0, len(ids))
	failures := []string{}
	totalEvents := 0
	for _, id := range ids {
		ok, count, err := h.Chain.Verify(c.Request.Context(), id)
		if err != nil {
			failures = append(failures, id+": "+err.Error())
			continue
		}
		results = append(results, result{IncidentID: id, OK: ok, EventCount: count})
		totalEvents += count
		if !ok {
			failures = append(failures, id)
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"ok":                 len(failures) == 0,
		"incidents_verified": len(results),
		"total_events":       totalEvents,
		"failures":           failures,
		"results":            results,
		"verified_at":        time.Now().UTC().Format(time.RFC3339Nano),
		"genesis_hash":       h.Chain.GenesisHash(),
	})
}

// Export answers GET /api/blackbox/export — full dump (incident + chain) per
// the ASSI-1.0 envelope used for transmission to Algerian authorities.
func (h *BlackboxHandler) Export(c *gin.Context) {
	ids, err := h.Chain.IncidentIDs(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "incident_ids_failed", "detail": err.Error()})
		return
	}
	type bundle struct {
		Incident   *domain.Incident    `json:"incident"`
		AuditChain []domain.AuditEvent `json:"audit_chain"`
		ChainOK    bool                `json:"chain_ok"`
	}
	bundles := make([]bundle, 0, len(ids))
	totalEvents := 0
	for _, id := range ids {
		inc, err := h.Incidents.GetByID(c.Request.Context(), id)
		if err != nil {
			continue
		}
		events, err := h.Chain.List(c.Request.Context(), audit.ListFilter{
			IncidentID: id,
			Order:      "asc",
			Limit:      1000,
		})
		if err != nil {
			continue
		}
		ok, _, _ := h.Chain.Verify(c.Request.Context(), id)
		totalEvents += len(events)
		bundles = append(bundles, bundle{Incident: inc, AuditChain: events, ChainOK: ok})
	}
	stats, _ := h.Chain.Stats(c.Request.Context())

	c.Header("Content-Disposition", `attachment; filename="sentinel-dz-blackbox-export.json"`)
	c.JSON(http.StatusOK, gin.H{
		"format_version":     "ASSI-1.0",
		"exported_at":        time.Now().UTC().Format(time.RFC3339Nano),
		"exported_by":        "SENTINEL.DZ",
		"regulatory_basis":   "Décret 26-07 (coordination ASSI) + Loi 18-07 Art. 38 (notification CNDP)",
		"chain_genesis_hash": h.Chain.GenesisHash(),
		"global_stats":       stats,
		"incident_count":     len(bundles),
		"audit_event_count":  totalEvents,
		"incidents":          bundles,
	})
}
