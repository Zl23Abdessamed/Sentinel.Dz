package threats

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/ws"
)

// NetworkScanner uses Nmap to detect devices on a network
type NetworkScanner struct {
	db        *gorm.DB
	hub       *ws.Hub
	subnet    string          // e.g., "192.168.1.0/24"
	whitelist map[string]bool // MAC -> whitelisted
}

func NewNetworkScanner(db *gorm.DB, hub *ws.Hub, subnet string) *NetworkScanner {
	ns := &NetworkScanner{
		db:        db,
		hub:       hub,
		subnet:    subnet,
		whitelist: make(map[string]bool),
	}
	ns.loadWhitelist()
	return ns
}

// loadWhitelist loads MAC addresses from the database
func (ns *NetworkScanner) loadWhitelist() error {
	var devices []domain.WhitelistDevice
	if err := ns.db.Find(&devices).Error; err != nil {
		return err
	}
	for _, dev := range devices {
		ns.whitelist[strings.ToUpper(dev.MACAddress)] = true
	}
	log.Printf("network scanner: loaded %d whitelisted devices", len(ns.whitelist))
	return nil
}

// Run starts the network scanner (call as goroutine)
func (ns *NetworkScanner) Run(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Minute)
	defer ticker.Stop()

	log.Printf("network scanner: starting (subnet: %s, scan every 3min)", ns.subnet)

	if err := ns.scan(); err != nil {
		log.Printf("network scanner initial scan: %v", err)
	}

	for {
		select {
		case <-ctx.Done():
			log.Printf("network scanner stopping: %v", ctx.Err())
			return
		case <-ticker.C:
			if err := ns.scan(); err != nil {
				log.Printf("network scanner scan: %v", err)
			}
		}
	}
}

// scan runs nmap and checks for unknown devices
func (ns *NetworkScanner) scan() error {
	// Run: nmap -sn 192.168.1.0/24 -oG - | grep "Host:"
	// Returns lines like: "Host: 192.168.1.100 ()"
	cmd := exec.Command("nmap", "-sn", ns.subnet, "-oG", "-")
	output, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("nmap exec: %w", err)
	}

	// Parse output for Host lines with MAC addresses
	// Typical format: "Host: 192.168.1.100 (Vendor Name)	Status: Up\tLatency: 0.00050s\tMAC: B8:27:EB:00:00:11"

	found := make(map[string]bool)
	for _, line := range strings.Split(string(output), "\n") {
		if !strings.Contains(line, "Host:") {
			continue
		}

		// Extract MAC if present (simple heuristic)
		parts := strings.Fields(line)
		var mac, ip string
		for i, part := range parts {
			if strings.Contains(part, ":") && len(part) > 5 {
				// Likely MAC address (XX:XX:XX:XX:XX:XX)
				if strings.Count(part, ":") == 5 {
					mac = strings.ToUpper(part)
				}
			}
			if i > 0 && ip == "" && isIPAddress(parts[i]) {
				ip = parts[i]
			}
		}

		if mac == "" || ip == "" {
			continue
		}

		found[mac] = true

		// Check whitelist
		if !ns.whitelist[mac] {
			log.Printf("network scanner: unknown device detected: %s (%s)", ip, mac)

			// Create incident
			incident := &domain.Incident{
				ID:              "INC-" + uuid.NewString()[:8],
				Channel:         domain.ChannelAutoScan,
				Category:        domain.CategoryRogueDevice,
				Severity:        domain.SeverityP2,
				TitleFr:         fmt.Sprintf("Appareil non autorisé détecté - %s", mac),
				TitleAr:         fmt.Sprintf("جهاز غير مصرح به مكتشوف - %s", mac),
				SummaryFr:       fmt.Sprintf("Appareil avec adresse MAC %s detected sur l'adresse IP %s", mac, ip),
				SummaryAr:       fmt.Sprintf("تم اكتشاف جهاز بعنوان MAC %s على عنوان IP %s", mac, ip),
				AffectedAssetID: mac,
				Status:          domain.StatusAutoQuarantined,
				Confidence:      95,
				CreatedAt:       time.Now().UTC(),
			}

			if err := ns.db.Create(incident).Error; err != nil {
				log.Printf("network scanner: create incident: %v", err)
			} else {
				// Create network device record
				netDev := &domain.NetworkDevice{
					ID:            uuid.NewString(),
					IPAddress:     ip,
					MACAddress:    mac,
					IsWhitelisted: false,
					IsIntruder:    true,
					IncidentID:    incident.ID,
					FirstSeen:     time.Now().UTC(),
					LastSeen:      time.Now().UTC(),
				}
				if err := ns.db.Create(netDev).Error; err != nil {
					log.Printf("network scanner: create device record: %v", err)
				}

				// Broadcast
				ns.hub.Broadcast(ws.Event{
					Type: "ROGUE_DEVICE_DETECTED",
					Data: map[string]interface{}{
						"incident_id": incident.ID,
						"ip_address":  ip,
						"mac_address": mac,
						"status":      "Active Intruder",
					},
				})
			}
		}
	}

	return nil
}

// AddToWhitelist adds a device to the whitelist
func (ns *NetworkScanner) AddToWhitelist(ctx context.Context, mac, vendor, description string) error {
	dev := &domain.WhitelistDevice{
		ID:          uuid.NewString(),
		MACAddress:  strings.ToUpper(mac),
		Vendor:      vendor,
		Description: description,
	}

	if err := ns.db.Create(dev).Error; err != nil {
		return err
	}

	ns.whitelist[strings.ToUpper(mac)] = true
	log.Printf("network scanner: added %s to whitelist", mac)
	return nil
}

// isIPAddress simple check for IP format
func isIPAddress(s string) bool {
	parts := strings.Split(s, ".")
	return len(parts) == 4
}
