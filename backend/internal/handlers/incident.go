package handlers

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"sentinel-dz/backend/internal/audit"
	"sentinel-dz/backend/internal/auth"
	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/repo"
	"sentinel-dz/backend/internal/ws"
)

// IncidentHandler covers basic CRUD + ack/escalate. Closing-with-report goes
// through report.go (which calls MarkResolved internally after streaming).
type IncidentHandler struct {
	Incidents repo.IncidentRepo
	Audit     *audit.Chain
	Hub       *ws.Hub
}

func NewIncidentHandler(i repo.IncidentRepo, c *audit.Chain, h *ws.Hub) *IncidentHandler {
	return &IncidentHandler{Incidents: i, Audit: c, Hub: h}
}

// Get answers GET /api/incident/:id
func (h *IncidentHandler) Get(c *gin.Context) {
	inc, err := h.Incidents.GetByID(c.Request.Context(), c.Param("id"))
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "incident_not_found", "detail": err.Error()})
		return
	}
	c.JSON(http.StatusOK, inc)
}

// List answers GET /api/incidents?limit=
//
// Scoping rules:
//   - ADMIN token (OrganizationID == "")  → full cross-org list via List()
//   - All other roles                     → ListByOrganization() scoped to the
//                                           JWT's org_id so analysts from org A
//                                           can never see org B's incidents.
//
// If a non-ADMIN token somehow has no org (e.g. a malformed seed token) we
// refuse with 403 rather than silently returning the global dataset.
func (h *IncidentHandler) List(c *gin.Context) {
	limit := 100
	if l := c.Query("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 {
			limit = n
		}
	}

	claims := auth.ClaimsFromContext(c)

	// ADMIN: no org constraint — serve the global list.
	if claims == nil || (claims.Role == "ADMIN" && claims.OrganizationID == "") {
		incidents, err := h.Incidents.List(c.Request.Context(), limit)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed", "detail": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"count": len(incidents), "incidents": incidents})
		return
	}

	// Non-ADMIN must have an org or we reject.
	if claims.OrganizationID == "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "no_org_in_token"})
		return
	}

	incidents, err := h.Incidents.ListByOrganization(c.Request.Context(), claims.OrganizationID, limit)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed", "detail": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"count":           len(incidents),
		"incidents":       incidents,
		"organization_id": claims.OrganizationID,
	})
}

// Acknowledge answers POST /api/incident/:id/ack
// Body (optional): {"actor":"role-or-name"} — defaults to "system".
func (h *IncidentHandler) Acknowledge(c *gin.Context) {
	id := c.Param("id")
	var body struct {
		Actor string `json:"actor"`
	}
	_ = c.ShouldBindJSON(&body)
	if body.Actor == "" {
		body.Actor = "system"
	}

	if err := h.Incidents.MarkAcknowledged(c.Request.Context(), id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "ack_failed", "detail": err.Error()})
		return
	}
	payload, _ := json.Marshal(map[string]any{"actor": body.Actor})
	_, _ = h.Audit.Append(c.Request.Context(), id, body.Actor, "ACK", payload)

	h.Hub.Broadcast(ws.Event{
		Type: "INCIDENT_ACKNOWLEDGED",
		Data: gin.H{"incident_id": id, "actor": body.Actor},
	})
	c.JSON(http.StatusOK, gin.H{"ok": true, "incident_id": id, "status": domain.StatusInProgress})
}

// Escalate answers POST /api/incident/:id/escalate
// Body: {"actor":"...","reason":"..."}
func (h *IncidentHandler) Escalate(c *gin.Context) {
	id := c.Param("id")
	var body struct {
		Actor  string `json:"actor"`
		Reason string `json:"reason"`
	}
	_ = c.ShouldBindJSON(&body)
	if body.Actor == "" {
		body.Actor = "system"
	}

	if err := h.Incidents.UpdateStatus(c.Request.Context(), id, domain.StatusEscalated); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "escalate_failed", "detail": err.Error()})
		return
	}
	payload, _ := json.Marshal(map[string]any{"actor": body.Actor, "reason": body.Reason})
	_, _ = h.Audit.Append(c.Request.Context(), id, body.Actor, "ESCALATED", payload)

	h.Hub.Broadcast(ws.Event{
		Type: "INCIDENT_ESCALATED",
		Data: gin.H{"incident_id": id, "actor": body.Actor, "reason": body.Reason},
	})
	c.JSON(http.StatusOK, gin.H{"ok": true, "incident_id": id, "status": domain.StatusEscalated})
}

// Close answers POST /api/incident/:id/close — manual close without report.
// (For report-then-close flow use POST /api/incident/:id/report.)
func (h *IncidentHandler) Close(c *gin.Context) {
	id := c.Param("id")
	var body struct {
		Actor string `json:"actor"`
	}
	_ = c.ShouldBindJSON(&body)
	if body.Actor == "" {
		body.Actor = "system"
	}

	if err := h.Incidents.MarkResolved(c.Request.Context(), id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "close_failed", "detail": err.Error()})
		return
	}
	payload, _ := json.Marshal(map[string]any{"actor": body.Actor, "by": "manual_close"})
	_, _ = h.Audit.Append(c.Request.Context(), id, body.Actor, "CLOSED", payload)

	h.Hub.Broadcast(ws.Event{
		Type: "INCIDENT_CLOSED",
		Data: gin.H{"incident_id": id, "actor": body.Actor},
	})
	c.JSON(http.StatusOK, gin.H{"ok": true, "incident_id": id, "status": domain.StatusResolved})
}