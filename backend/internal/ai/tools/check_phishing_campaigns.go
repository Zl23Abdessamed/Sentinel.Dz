package tools

import (
	"context"
	"encoding/json"
	"strings"
)

// demoCampaigns mirrors spec §8 — five Algerian-specific phishing campaigns.
var demoCampaigns = []map[string]any{
	{"name_fr": "Fake Algérie Poste — blocked parcel", "category": "delivery", "report_count": 47, "last_seen": "2026-05-01T19:30:00+01:00"},
	{"name_fr": "Fake CCP — your account will be closed", "category": "banking", "report_count": 31, "last_seen": "2026-05-01T22:15:00+01:00"},
	{"name_fr": "Fake Sonelgaz — unpaid invoice", "category": "utility", "report_count": 22, "last_seen": "2026-04-30T09:10:00+01:00"},
	{"name_fr": "Fake Ministry ESRS — credentials update", "category": "ministry", "report_count": 14, "last_seen": "2026-05-02T07:50:00+01:00"},
	{"name_fr": "Fake ARPCE — operator verification", "category": "telecom", "report_count": 8, "last_seen": "2026-04-29T14:40:00+01:00"},
}

func CheckKnownPhishingCampaigns() Tool {
	return Tool{
		Name:        "check_known_phishing_campaigns",
		Description: "Searches the database of known Algerian phishing campaigns. Returns the matches + total monthly count for all campaigns.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"keyword": map[string]any{
					"type":        "string",
					"description": "Keyword to search for (e.g., 'ministry', 'CCP', 'Sonelgaz', 'poste'). Provide an empty string to return all.",
				},
			},
			"required": []string{"keyword"},
		},
		Execute: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Keyword string `json:"keyword"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			kw := strings.ToLower(strings.TrimSpace(p.Keyword))
			matches := []map[string]any{}
			total := 0
			for _, c := range demoCampaigns {
				total += c["report_count"].(int)
				if kw == "" || strings.Contains(strings.ToLower(c["name_fr"].(string)), kw) {
					matches = append(matches, c)
				}
			}
			b, _ := json.Marshal(map[string]any{
				"matches":          matches,
				"total_this_month": total,
			})
			return string(b), nil
		},
	}
}
