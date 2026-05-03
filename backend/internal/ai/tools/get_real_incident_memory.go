package tools

import (
	"context"
	"encoding/json"
	"strings"
)

// demoRealIncidents — sector-anonymized Algerian breach precedents from spec §8.
// The agent cites these to give answers grounded in real DZ history (the
// "real-incident memory" innovation hook).
var demoRealIncidents = map[string][]string{
	"PHISHING": {
		"March 2024 — 'Ministry' phishing wave affecting 14 Algerian universities; average click rate 23%.",
		"Q3 2022 — Algerian telecom operator, 2.3M records leaked following administrative phishing; 47 days undetected.",
	},
	"RANSOMWARE": {
		"2023 — State health mutual targeted by ransomware; partial restoration from 11-day-old backups.",
		"2023 — State energy provider, ransomware incident with billing halted for 4 days.",
	},
	"CREDENTIAL_LEAK": {
		"Q3 2022 — Algerian telecom operator, 2.3M records leaked (emails + password hashes).",
	},
	"SUSPICIOUS_LOGIN": {
		"2024 — Ministry executive account used from Southeast Asia for 6h before detection; no exfiltrated files.",
	},
	"LOST_DEVICE": {
		"No anonymized sector precedent in the 2022-2024 corpus.",
	},
	"ACCOUNT_TAKEOVER": {
		"2023 — Takeover of 14 public bank email accounts via targeted phishing; detected within 9h.",
	},
}

func GetRealIncidentMemory() Tool {
	return Tool{
		Name:        "get_real_incident_memory",
		Description: "Returns anonymized Algerian precedents by sector for a given incident category. Use to contextualize a report with national history.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"category": map[string]any{
					"type":        "string",
					"description": "Category (PHISHING, RANSOMWARE, CREDENTIAL_LEAK, SUSPICIOUS_LOGIN, ACCOUNT_TAKEOVER, LOST_DEVICE).",
				},
			},
			"required": []string{"category"},
		},
		Execute: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Category string `json:"category"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			cat := strings.ToUpper(strings.TrimSpace(p.Category))
			memories, ok := demoRealIncidents[cat]
			if !ok {
				memories = []string{"No anonymized sector precedent in the corpus for this category."}
			}
			b, _ := json.Marshal(map[string]any{"category": cat, "memories": memories})
			return string(b), nil
		},
	}
}
