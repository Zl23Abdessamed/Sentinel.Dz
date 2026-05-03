package threats

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"

	"sentinel-dz/backend/internal/ai"
	"sentinel-dz/backend/internal/domain"
	"sentinel-dz/backend/internal/ws"
)

const logAnalysisPrompt = `You are a cybersecurity analyst reviewing server access logs.
Analyze these logs and identify anomalies:
- Users downloading abnormally high number of files
- Accesses outside working hours (3 AM - 5 AM is suspicious)
- Access to critical files/directories
- Repeated login failures

Return ONLY valid JSON (no markdown):
{
  "anomalies": [
    {
      "user": "username",
      "anomaly_type": "mass_exfiltration|odd_hours|critical_access",
      "details": "what happened",
      "severity": "CRITICAL|HIGH|MEDIUM"
    }
  ]
}
If no anomalies, return {"anomalies": []}`

type LogAnomalyResult struct {
	Anomalies []struct {
		User        string `json:"user"`
		AnomalyType string `json:"anomaly_type"`
		Details     string `json:"details"`
		Severity    string `json:"severity"`
	} `json:"anomalies"`
}

// LogMonitor analyzes server logs for anomalies
type LogMonitor struct {
	db       *gorm.DB
	aiClient *ai.Client
	hub      *ws.Hub
	logFile  string
	lastPos  int64
}

func NewLogMonitor(db *gorm.DB, aiClient *ai.Client, hub *ws.Hub, logFile string) *LogMonitor {
	return &LogMonitor{
		db:       db,
		aiClient: aiClient,
		hub:      hub,
		logFile:  logFile,
		lastPos:  0,
	}
}

// Run starts the log monitor (call as goroutine)
func (lm *LogMonitor) Run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	log.Printf("log monitor: starting (file: %s, check every 5min)", lm.logFile)

	if err := lm.scan(); err != nil {
		log.Printf("log monitor initial scan: %v", err)
	}

	for {
		select {
		case <-ctx.Done():
			log.Printf("log monitor stopping: %v", ctx.Err())
			return
		case <-ticker.C:
			if err := lm.scan(); err != nil {
				log.Printf("log monitor scan: %v", err)
			}
		}
	}
}

// scan reads recent log lines and analyzes them
func (lm *LogMonitor) scan() error {
	file, err := os.Open(lm.logFile)
	if err != nil {
		return fmt.Errorf("open log: %w", err)
	}
	defer file.Close()

	// Seek to last position
	if lm.lastPos > 0 {
		if _, err := file.Seek(lm.lastPos, 0); err != nil {
			log.Printf("log monitor seek: %v (resetting)", err)
			lm.lastPos = 0
		}
	}

	var lines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() && len(lines) < 100 {
		lines = append(lines, scanner.Text())
	}

	if len(lines) == 0 {
		return nil
	}

	// Update position
	pos, _ := file.Seek(0, 1)
	lm.lastPos = pos

	// Analyze
	logText := strings.Join(lines, "\n")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := lm.aiClient.ChatJSON(ctx, logAnalysisPrompt, logText)
	if err != nil {
		return fmt.Errorf("ai analysis: %w", err)
	}

	var result LogAnomalyResult
	if err := json.Unmarshal(resp, &result); err != nil {
		return fmt.Errorf("unmarshal result: %w", err)
	}

	// Process anomalies
	for _, anom := range result.Anomalies {
		anomaly := &domain.LogAnomaly{
			ID:          uuid.NewString(),
			User:        anom.User,
			AnomalyType: anom.AnomalyType,
			Details:     anom.Details,
			Severity:    anom.Severity,
			AIReason:    anom.Details,
			DetectedAt:  time.Now().UTC(),
		}

		// Create incident if CRITICAL or HIGH
		if anom.Severity == "CRITICAL" || anom.Severity == "HIGH" {
			sevMap := map[string]domain.Severity{
				"CRITICAL": domain.SeverityP1,
				"HIGH":     domain.SeverityP2,
				"MEDIUM":   domain.SeverityP3,
			}
			sev := sevMap[anom.Severity]

			inc := &domain.Incident{
				ID:                "INC-" + uuid.NewString()[:8],
				Channel:           domain.ChannelAutoScan,
				Category:          domain.CategoryMassExfiltration,
				Severity:          sev,
				TitleFr:           fmt.Sprintf("Anomalie détectée - %s", anom.AnomalyType),
				TitleAr:           fmt.Sprintf("تم اكتشاف شذوذ - %s", anom.AnomalyType),
				SummaryFr:         anom.Details,
				SummaryAr:         anom.Details,
				AffectedUserEmail: anom.User,
				Status:            domain.StatusAutoQuarantined,
				Confidence:        85,
				CreatedAt:         time.Now().UTC(),
			}

			if err := lm.db.Create(inc).Error; err != nil {
				log.Printf("log anomaly: create incident: %v", err)
			} else {
				anomaly.IncidentID = inc.ID
				anomaly.ActionTaken = "User Account Monitored"

				// Broadcast
				lm.hub.Broadcast(ws.Event{
					Type: "LOG_ANOMALY_DETECTED",
					Data: map[string]interface{}{
						"incident_id":  inc.ID,
						"user":         anom.User,
						"anomaly_type": anom.AnomalyType,
						"severity":     anom.Severity,
						"action_taken": "User Account Monitored",
					},
				})
			}
		}

		// Persist anomaly
		if err := lm.db.Create(anomaly).Error; err != nil {
			log.Printf("log anomaly: persist: %v", err)
		}
	}

	return nil
}
