package tools

import (
	"context"
	"encoding/json"
	"strings"
)

type contact struct {
	Role          string `json:"role"`
	Name          string `json:"name"`
	ContactMethod string `json:"contact_method"`
}

// demoEscalations matches the (category, severity) → role chain conventions
// from spec §8 (Algerian institution staff names + the demo Telegram bot).
var demoEscalations = map[string][]contact{
	"PHISHING_P1": {
		{Role: "RESPONDER", Name: "SOC Team", ContactMethod: "telegram://@SentinelDZ_DemoBot"},
		{Role: "CISO", Name: "Rachid Mansouri", ContactMethod: "tel:+213-555-001"},
		{Role: "DPO", Name: "Dalila Hamdi", ContactMethod: "email:dpo@institution.dz"},
		{Role: "DIRECTOR", Name: "Mohamed Larbi", ContactMethod: "tel:+213-555-002"},
	},
	"PHISHING_P2": {
		{Role: "RESPONDER", Name: "SOC Team", ContactMethod: "telegram://@SentinelDZ_DemoBot"},
		{Role: "CISO", Name: "Rachid Mansouri", ContactMethod: "tel:+213-555-001"},
		{Role: "DPO", Name: "Dalila Hamdi", ContactMethod: "email:dpo@institution.dz"},
	},
	"PHISHING_P3": {
		{Role: "RESPONDER", Name: "SOC Team", ContactMethod: "telegram://@SentinelDZ_DemoBot"},
		{Role: "CISO", Name: "Rachid Mansouri", ContactMethod: "tel:+213-555-001"},
	},
	"RANSOMWARE_P1": {
		{Role: "RESPONDER", Name: "SOC Team", ContactMethod: "telegram://@SentinelDZ_DemoBot"},
		{Role: "CISO", Name: "Rachid Mansouri", ContactMethod: "tel:+213-555-001"},
		{Role: "DPO", Name: "Dalila Hamdi", ContactMethod: "email:dpo@institution.dz"},
		{Role: "DIRECTOR", Name: "Mohamed Larbi", ContactMethod: "tel:+213-555-002"},
		{Role: "DZ-CERT", Name: "National Alert Center", ContactMethod: "https://cert.dz/incident"},
	},
	"SUSPICIOUS_LOGIN_P2": {
		{Role: "RESPONDER", Name: "SOC Team", ContactMethod: "telegram://@SentinelDZ_DemoBot"},
		{Role: "CISO", Name: "Rachid Mansouri", ContactMethod: "tel:+213-555-001"},
	},
	"LOST_DEVICE_P3": {
		{Role: "RESPONDER", Name: "SOC Team", ContactMethod: "telegram://@SentinelDZ_DemoBot"},
		{Role: "DPO", Name: "Dalila Hamdi", ContactMethod: "email:dpo@institution.dz"},
	},
}

func GetEscalationChain() Tool {
	return Tool{
		Name:        "get_escalation_chain",
		Description: "Returns the escalation chain (roles + contacts) for a given (category, severity). Use after classifying an incident.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"category": map[string]any{
					"type":        "string",
					"description": "Incident category (PHISHING, RANSOMWARE, LOST_DEVICE, SUSPICIOUS_LOGIN, ...).",
				},
				"severity": map[string]any{
					"type": "string",
					"enum": []string{"P1", "P2", "P3", "P4"},
				},
			},
			"required": []string{"category", "severity"},
		},
		Execute: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Category string `json:"category"`
				Severity string `json:"severity"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			key := strings.ToUpper(strings.TrimSpace(p.Category)) + "_" + strings.ToUpper(strings.TrimSpace(p.Severity))
			chain, ok := demoEscalations[key]
			if !ok {
				chain = []contact{
					{Role: "RESPONDER", Name: "SOC Team", ContactMethod: "telegram://@SentinelDZ_DemoBot"},
					{Role: "CISO", Name: "Rachid Mansouri", ContactMethod: "tel:+213-555-001"},
					{Role: "DPO", Name: "Dalila Hamdi", ContactMethod: "email:dpo@institution.dz"},
				}
			}
			b, _ := json.Marshal(map[string]any{
				"category": p.Category,
				"severity": p.Severity,
				"chain":    chain,
			})
			return string(b), nil
		},
	}
}
