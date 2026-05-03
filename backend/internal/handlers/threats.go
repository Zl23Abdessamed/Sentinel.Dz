package handlers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"sentinel-dz/backend/internal/domain"
)

// ThreatsHandler exposes threat monitoring endpoints
type ThreatsHandler struct {
	db *gorm.DB
}

func NewThreatsHandler(db *gorm.DB) *ThreatsHandler {
	return &ThreatsHandler{db: db}
}

// ListPhishingScans returns recent phishing scans
// GET /api/threats/phishing?limit=50
func (h *ThreatsHandler) ListPhishingScans(c *gin.Context) {
	limit := 50
	if l := c.Query("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 {
			limit = n
		}
	}

	var scans []domain.PhishingScan
	if err := h.db.Order("scanned_at DESC").Limit(limit).Find(&scans).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed", "detail": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"count": len(scans),
		"scans": scans,
	})
}

// GetPhishingScan returns a single scan
// GET /api/threats/phishing/:id
func (h *ThreatsHandler) GetPhishingScan(c *gin.Context) {
	var scan domain.PhishingScan
	if err := h.db.First(&scan, "id = ?", c.Param("id")).Error; err != nil {
		if err == gorm.ErrRecordNotFound {
			c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "query_failed", "detail": err.Error()})
		}
		return
	}
	c.JSON(http.StatusOK, scan)
}

// ListLogAnomalies returns detected log anomalies
// GET /api/threats/anomalies?limit=50
func (h *ThreatsHandler) ListLogAnomalies(c *gin.Context) {
	limit := 50
	if l := c.Query("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 {
			limit = n
		}
	}

	var anomalies []domain.LogAnomaly
	if err := h.db.Order("detected_at DESC").Limit(limit).Find(&anomalies).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed", "detail": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"count":     len(anomalies),
		"anomalies": anomalies,
	})
}

// ListNetworkDevices returns detected network devices
// GET /api/threats/devices?intruders_only=true
func (h *ThreatsHandler) ListNetworkDevices(c *gin.Context) {
	query := h.db
	if c.Query("intruders_only") == "true" {
		query = query.Where("is_intruder = ?", true)
	}

	var devices []domain.NetworkDevice
	if err := query.Order("last_seen DESC").Find(&devices).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed", "detail": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"count":   len(devices),
		"devices": devices,
	})
}

// AddWhitelistDevice adds a device to the whitelist
// POST /api/threats/whitelist
func (h *ThreatsHandler) AddWhitelistDevice(c *gin.Context) {
	var req struct {
		MACAddress  string `json:"mac_address" binding:"required"`
		IPAddress   string `json:"ip_address"`
		Vendor      string `json:"vendor"`
		Description string `json:"description"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "detail": err.Error()})
		return
	}

	dev := &domain.WhitelistDevice{
		ID:          "wl_" + generateID(),
		MACAddress:  req.MACAddress,
		IPAddress:   req.IPAddress,
		Vendor:      req.Vendor,
		Description: req.Description,
	}

	if err := h.db.Create(dev).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "create_failed", "detail": err.Error()})
		return
	}

	c.JSON(http.StatusCreated, dev)
}

// ListWhitelist returns all whitelisted devices
// GET /api/threats/whitelist
func (h *ThreatsHandler) ListWhitelist(c *gin.Context) {
	var devices []domain.WhitelistDevice
	if err := h.db.Find(&devices).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "list_failed", "detail": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"count":   len(devices),
		"devices": devices,
	})
}

// RemoveWhitelistDevice removes a device from the whitelist
// DELETE /api/threats/whitelist/:mac_address
func (h *ThreatsHandler) RemoveWhitelistDevice(c *gin.Context) {
	mac := c.Param("mac")
	if err := h.db.Delete(&domain.WhitelistDevice{}, "mac_address = ?", mac).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "delete_failed", "detail": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"ok": true, "mac_address": mac})
}

func generateID() string {
	// Simple ID generation
	return strconv.FormatInt(time.Now().UnixNano(), 36)
}
