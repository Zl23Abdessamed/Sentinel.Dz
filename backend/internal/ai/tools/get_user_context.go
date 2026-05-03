package tools

import (
	"context"
	"encoding/json"
	"strings"
)

// demoUsers is the seed corpus from spec §8 — Algerian institution employees
// with realistic recent-login patterns (Salima's Hanoï anomaly is intentional
// for the suspicious-login demo).
var demoUsers = map[string]map[string]any{
	"amel.benali@univ-alger.dz": {
		"name":        "Amel Benali",
		"department":  "Accounting",
		"institution": "University of Algiers",
		"role":        "Administrative Agent",
		"recent_logins": []map[string]any{
			{"timestamp": "2026-05-02T07:42:00+01:00", "location": "Algiers", "device": "ThinkPad-AB", "result": "success"},
			{"timestamp": "2026-05-01T16:10:00+01:00", "location": "Algiers", "device": "ThinkPad-AB", "result": "success"},
		},
		"devices": []string{"ThinkPad-AB (Windows 11)", "iPhone-12 (MDM)"},
	},
	"karim.saidi@univ-oran.dz": {
		"name":        "Karim Saidi",
		"department":  "Exams",
		"institution": "University of Oran",
		"role":        "Secretary",
		"recent_logins": []map[string]any{
			{"timestamp": "2026-05-02T08:15:00+01:00", "location": "Oran", "device": "Dell-KS", "result": "success"},
		},
		"devices": []string{"Dell-KS (Windows 10)"},
	},
	"salima.khelifi@sante.gov.dz": {
		"name":        "Salima Khelifi",
		"department":  "General Directorate",
		"institution": "Ministry of Health",
		"role":        "Executive",
		"recent_logins": []map[string]any{
			{"timestamp": "2026-05-02T03:42:00+01:00", "location": "Hanoi, Vietnam", "device": "Unknown-Browser", "result": "success", "anomaly": true},
			{"timestamp": "2026-05-01T17:20:00+01:00", "location": "Algiers", "device": "Surface-SK", "result": "success"},
		},
		"devices": []string{"Surface-SK (Windows 11)"},
	},
}

func GetUserContext() Tool {
	return Tool{
		Name:        "get_user_context",
		Description: "Returns the context of a user (name, department, institution, recent logins, devices) from their professional email. Use when the report involves a specific account.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"email": map[string]any{
					"type":        "string",
					"description": "Professional email of the user (e.g., amel.benali@univ-alger.dz).",
				},
			},
			"required": []string{"email"},
		},
		Execute: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Email string `json:"email"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			email := strings.ToLower(strings.TrimSpace(p.Email))
			if u, ok := demoUsers[email]; ok {
				b, _ := json.Marshal(u)
				return string(b), nil
			}
			generic := map[string]any{
				"name":          p.Email,
				"department":    "Unknown",
				"institution":   "Unknown",
				"role":          "Unknown",
				"recent_logins": []map[string]any{},
				"devices":       []string{},
				"note":          "User not listed in the demo corpus.",
			}
			b, _ := json.Marshal(generic)
			return string(b), nil
		},
	}
}
