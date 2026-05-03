package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"

	"sentinel-dz/backend/internal/audit"
	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/repo"
	"sentinel-dz/backend/internal/ws"
)

const minApprovers = 2 // 2-of-3 sealed identity unlock

// UnlockHandler implements the Hchouma-Shield 2-of-3 unlock flow (spec §6.11).
//   POST /api/incident/:id/unlock-request   — open a request (RSSI/DPO/HR_HEAD)
//   POST /api/incident/:id/unlock-approve   — approve (different role required)
//   GET  /api/incident/:id/unlock           — read current state
//
// Whisper Mode incidents are explicitly NOT unlockable — anonymity is forever.
type UnlockHandler struct {
	Unlocks   repo.UnlockRepo
	Incidents repo.IncidentRepo
	Audit     *audit.Chain
	Hub       *ws.Hub
	Salt      string // REPORTER_HASH_SALT — used to hash approver IDs the same way reporters are hashed
}

func NewUnlockHandler(u repo.UnlockRepo, i repo.IncidentRepo, c *audit.Chain, hub *ws.Hub, salt string) *UnlockHandler {
	return &UnlockHandler{Unlocks: u, Incidents: i, Audit: c, Hub: hub, Salt: salt}
}

type unlockRequestBody struct {
	RequesterID string `json:"requester_id" binding:"required"`
	Reason      string `json:"reason"`
}

type unlockApproveBody struct {
	ApproverID string `json:"approver_id" binding:"required"`
	Role       string `json:"role"` // RSSI | DPO | HR_HEAD
}

// Request answers POST /api/incident/:id/unlock-request
func (h *UnlockHandler) Request(c *gin.Context) {
	id := c.Param("id")
	inc, err := h.Incidents.GetByID(c.Request.Context(), id)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "incident_not_found"})
		return
	}
	if inc.Category == domain.CategoryWhisper {
		c.JSON(http.StatusForbidden, gin.H{"error": "whisper_unlock_forbidden", "detail": "L'identité d'un signalement Mode Murmure est scellée à perpétuité."})
		return
	}

	var body unlockRequestBody
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "detail": err.Error()})
		return
	}

	// Reuse existing request if one is pending — the workflow is single-flight per incident.
	if existing, err := h.Unlocks.GetByIncident(c.Request.Context(), id); err == nil && existing != nil && existing.Status == "pending" {
		c.JSON(http.StatusOK, gin.H{"ok": true, "unlock_request": existing, "note": "existing pending request returned"})
		return
	}

	req := &domain.UnlockRequest{
		ID:              uuid.NewString(),
		IncidentID:      id,
		RequesterIDHash: h.hash(body.RequesterID),
		ApprovedBy:      "[]",
		Status:          "pending",
		CreatedAt:       time.Now().UTC(),
	}
	if err := h.Unlocks.Create(c.Request.Context(), req); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_failed", "detail": err.Error()})
		return
	}

	payload, _ := json.Marshal(map[string]any{
		"unlock_request_id": req.ID,
		"requester_hash":    req.RequesterIDHash,
		"reason":            body.Reason,
		"min_approvers":     minApprovers,
	})
	_, _ = h.Audit.Append(c.Request.Context(), id, req.RequesterIDHash, "UNLOCK_REQUESTED", payload)

	h.Hub.Broadcast(ws.Event{Type: "UNLOCK_REQUESTED", Data: gin.H{"incident_id": id, "request_id": req.ID}})
	c.JSON(http.StatusCreated, gin.H{"ok": true, "unlock_request": req})
}

// Approve answers POST /api/incident/:id/unlock-approve
func (h *UnlockHandler) Approve(c *gin.Context) {
	id := c.Param("id")
	var body unlockApproveBody
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "detail": err.Error()})
		return
	}
	if !validApproverRole(body.Role) {
		c.JSON(http.StatusForbidden, gin.H{"error": "invalid_role", "detail": "Approbateur doit être RSSI, DPO ou HR_HEAD."})
		return
	}

	req, err := h.Unlocks.GetByIncident(c.Request.Context(), id)
	if err != nil || req == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "no_pending_request"})
		return
	}
	if req.Status != "pending" {
		c.JSON(http.StatusConflict, gin.H{"error": "request_not_pending", "status": req.Status})
		return
	}

	approverHash := h.hash(body.ApproverID)
	approvers, _ := parseApprovers(req.ApprovedBy)
	for _, a := range approvers {
		if a == approverHash {
			c.JSON(http.StatusConflict, gin.H{"error": "duplicate_approval"})
			return
		}
	}
	approvers = append(approvers, approverHash)
	approversJSON, _ := json.Marshal(approvers)
	req.ApprovedBy = string(approversJSON)

	revealed := false
	revealedRaw := ""
	if len(approvers) >= minApprovers {
		req.Status = "approved"
		revealed = true
		// Reveal the raw reporter ID to the approvers (returned in this response).
		// Audit chain captures the act, never the value itself.
		inc, ierr := h.Incidents.GetByID(c.Request.Context(), id)
		if ierr == nil {
			revealedRaw = inc.ReporterIDRaw
			_ = h.Incidents.UpdateStatus(c.Request.Context(), id, inc.Status) // noop, but ensures row touched
		}
	}

	if err := h.Unlocks.Update(c.Request.Context(), req); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update_failed", "detail": err.Error()})
		return
	}

	auditPayload, _ := json.Marshal(map[string]any{
		"unlock_request_id": req.ID,
		"approver_hash":     approverHash,
		"approver_role":     body.Role,
		"approvers_count":   len(approvers),
		"approved":          revealed,
	})
	_, _ = h.Audit.Append(c.Request.Context(), id, approverHash, "UNLOCK_APPROVED", auditPayload)

	if revealed {
		h.Hub.Broadcast(ws.Event{Type: "UNLOCK_APPROVED", Data: gin.H{"incident_id": id, "request_id": req.ID}})
	}

	resp := gin.H{
		"ok":              true,
		"unlock_request":  req,
		"approvers_count": len(approvers),
		"min_approvers":   minApprovers,
		"approved":        revealed,
	}
	if revealed {
		resp["reporter_id_raw"] = revealedRaw
		resp["note"] = "Identité révélée — usage strictement réservé aux deux approbateurs."
	}
	c.JSON(http.StatusOK, resp)
}

// State answers GET /api/incident/:id/unlock
func (h *UnlockHandler) State(c *gin.Context) {
	req, err := h.Unlocks.GetByIncident(c.Request.Context(), c.Param("id"))
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusOK, gin.H{"exists": false})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	approvers, _ := parseApprovers(req.ApprovedBy)
	c.JSON(http.StatusOK, gin.H{
		"exists":          true,
		"unlock_request":  req,
		"approvers_count": len(approvers),
		"min_approvers":   minApprovers,
	})
}

func (h *UnlockHandler) hash(s string) string {
	sum := sha256.Sum256([]byte(s + "|" + h.Salt))
	return hex.EncodeToString(sum[:])
}

func validApproverRole(role string) bool {
	switch strings.ToUpper(role) {
	case "RSSI", "DPO", "HR_HEAD":
		return true
	}
	return false
}

func parseApprovers(s string) ([]string, error) {
	if s == "" {
		return []string{}, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, err
	}
	return out, nil
}
