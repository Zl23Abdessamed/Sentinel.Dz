package tools

import (
	"context"
	"encoding/json"
	"strings"
)

type regRef struct {
	Law           string   `json:"law"`
	Article       string   `json:"article"`
	Jurisdiction  string   `json:"jurisdiction"`
	DeadlineHours int      `json:"deadline_hours"`
	Requirements  []string `json:"requirements"`
}

// demoRegRefs maps cyber scenarios to applicable Algerian regulations. Used by
// the agent and surfaced in <RegulatoryReference> blockquote on the UI.
var demoRegRefs = map[string][]regRef{
	"data_breach": {
		{Law: "Law 18-07", Article: "Art. 38", Jurisdiction: "Algeria / CNDP", DeadlineHours: 72, Requirements: []string{
			"Notify CNDP within 72h",
			"Keep a register of breaches",
			"Notify affected persons if high risk",
		}},
		{Law: "Decree 26-07", Article: "ASSI Coordination", Jurisdiction: "Algeria", DeadlineHours: 0, Requirements: []string{
			"Inform ASSI for national coordination (public institutions)",
		}},
	},
	"ransomware": {
		{Law: "Law 09-04", Article: "Cybercrime (mod. 16-02)", Jurisdiction: "Algeria", DeadlineHours: 0, Requirements: []string{
			"Preserve digital evidence",
			"Report to DZ-CERT",
		}},
		{Law: "Law 18-07", Article: "Art. 38", Jurisdiction: "Algeria / CNDP", DeadlineHours: 72, Requirements: []string{
			"Notify CNDP if personal data affected",
		}},
	},
	"phishing": {
		{Law: "Law 18-07", Article: "Art. 38", Jurisdiction: "Algeria / CNDP", DeadlineHours: 72, Requirements: []string{
			"Assess if a breach occurred",
			"Notify CNDP if credential compromise confirmed",
		}},
	},
	"lost_device": {
		{Law: "Law 18-04", Article: "Data in transit", Jurisdiction: "Algeria", DeadlineHours: 0, Requirements: []string{
			"Remote lock device via MDM",
			"Assess sensitivity of stored data",
		}},
	},
}

func LookupRegulatoryRequirement() Tool {
	return Tool{
		Name:        "lookup_regulatory_requirement",
		Description: "Returns Algerian regulatory obligations applicable to a cyber scenario (data_breach, ransomware, phishing, lost_device, credential_leak, suspicious_login).",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"scenario": map[string]any{
					"type":        "string",
					"enum":        []string{"data_breach", "ransomware", "phishing", "lost_device", "credential_leak", "suspicious_login"},
					"description": "Cyber scenario. credential_leak and suspicious_login → mapped to data_breach.",
				},
			},
			"required": []string{"scenario"},
		},
		Execute: func(ctx context.Context, args json.RawMessage) (string, error) {
			var p struct {
				Scenario string `json:"scenario"`
			}
			if err := json.Unmarshal(args, &p); err != nil {
				return "", err
			}
			scenario := strings.ToLower(strings.TrimSpace(p.Scenario))
			if scenario == "credential_leak" || scenario == "suspicious_login" {
				scenario = "data_breach"
			}
			refs, ok := demoRegRefs[scenario]
			if !ok {
				refs = demoRegRefs["data_breach"]
			}
			b, _ := json.Marshal(map[string]any{"scenario": scenario, "refs": refs})
			return string(b), nil
		},
	}
}
