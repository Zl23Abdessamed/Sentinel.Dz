package domain

import (
	"encoding/json"
	"time"
)

type IncidentCategory string

const (
	CategoryPhishing        IncidentCategory = "PHISHING"
	CategoryLostDevice      IncidentCategory = "LOST_DEVICE"
	CategoryRansomware      IncidentCategory = "RANSOMWARE"
	CategoryCredentialLeak  IncidentCategory = "CREDENTIAL_LEAK"
	CategorySuspiciousLogin IncidentCategory = "SUSPICIOUS_LOGIN"
	CategoryAccountTakeover IncidentCategory = "ACCOUNT_TAKEOVER"
	CategoryMalware         IncidentCategory = "MALWARE"
	CategoryBEC             IncidentCategory = "BUSINESS_EMAIL_COMPROMISE"
	CategoryMassExfiltration IncidentCategory = "MASS_EXFILTRATION"
	CategoryRogueDevice     IncidentCategory = "ROGUE_DEVICE"
	CategoryWhisper         IncidentCategory = "WHISPER"
	CategoryOther           IncidentCategory = "OTHER"
)

type Severity string

const (
	SeverityP1 Severity = "P1"
	SeverityP2 Severity = "P2"
	SeverityP3 Severity = "P3"
	SeverityP4 Severity = "P4"
)

type IncidentStatus string

const (
	StatusActive         IncidentStatus = "ACTIVE"
	StatusInProgress     IncidentStatus = "IN_PROGRESS"
	StatusResolved       IncidentStatus = "RESOLVED"
	StatusEscalated      IncidentStatus = "ESCALATED"
	StatusArchived       IncidentStatus = "ARCHIVED"
	StatusAutoQuarantined IncidentStatus = "AUTO_QUARANTINED"
)

type ReportingChannel string

const (
	ChannelWeb        ReportingChannel = "WEB"
	ChannelTelegram   ReportingChannel = "TELEGRAM"
	ChannelBookmarklet ReportingChannel = "BOOKMARKLET"
	ChannelWhatsApp   ReportingChannel = "WHATSAPP"
	ChannelEmail      ReportingChannel = "EMAIL"
	ChannelAutoScan   ReportingChannel = "AUTO_SCAN"
)

// WorkflowStepModel is the typed representation of one step stored inside
// Incident.WorkflowSteps (a JSON text column). Use ParseWorkflowSteps /
// MarshalWorkflowSteps to read and write it.
type WorkflowStepModel struct {
	StepFr     string `json:"step_fr"`
	Role       string `json:"role"`
	SLAMinutes int    `json:"sla_minutes"`
	Automation string `json:"automation,omitempty"`
}

// RegulatoryRefModel is the typed representation stored inside
// Incident.RegulatoryRefs. Use ParseRegulatoryRefs / MarshalRegulatoryRefs.
type RegulatoryRefModel struct {
	Law           string `json:"law"`
	Article       string `json:"article"`
	Jurisdiction  string `json:"jurisdiction"`
	DeadlineHours int    `json:"deadline_hours,omitempty"`
}

// Incident is the central GORM model. All references to "asset" are user
// accounts or devices — NEVER industrial equipment (cf. spec §0 rule 8).
type Incident struct {
	ID             string `gorm:"primaryKey" json:"id"`
	OrganizationID string `gorm:"index" json:"organization_id"`
	DepartmentID   string `gorm:"index" json:"department_id,omitempty"`
	ReporterIDHash string `json:"reporter_id_hash"`
	// ReporterIDRaw is stored encrypted-at-rest in spec but plain here for
	// the demo. NEVER serialised in normal API responses (json:"-"). Only the
	// 2-of-3 unlock flow returns it.
	ReporterIDRaw       string           `gorm:"column:reporter_id_raw" json:"-"`
	ReporterRevealed    bool             `gorm:"default:false" json:"reporter_revealed"`
	Channel             ReportingChannel `json:"channel"`
	Category            IncidentCategory `json:"category"`
	Severity            Severity         `json:"severity"`
	TitleFr             string           `json:"title_fr"`
	TitleAr             string           `json:"title_ar"`
	SummaryFr           string           `json:"summary_fr"`
	SummaryAr           string           `json:"summary_ar"`
	RawDarijaTranscript string           `json:"raw_darija_transcript"`
	RawFrTranscript     string           `json:"raw_fr_transcript"`
	RawArTranscript     string           `json:"raw_ar_transcript"`
	AffectedUserEmail   string           `json:"affected_user_email"`
	AffectedAssetID     string           `json:"affected_asset_id"`
	MatchedCampaign     string           `json:"matched_campaign"`
	SLAMinutes          int              `json:"sla_minutes"`
	PlaybookID          string           `json:"playbook_id"`
	DecisionTreePath    string           `gorm:"type:text" json:"decision_tree_path"`
	GracePeriodFlag     bool             `gorm:"default:false" json:"grace_period_flag"`
	// JSON text columns — use the Parse*/Marshal* helpers below.
	WorkflowSteps   string `gorm:"type:text" json:"workflow_steps"`
	EscalationChain string `gorm:"type:text" json:"escalation_chain"`
	RegulatoryRefs  string `gorm:"type:text" json:"regulatory_refs"`
	Loi1807Triggered  bool       `gorm:"default:false" json:"loi_18_07_triggered"`
	Loi1807DeadlineAt *time.Time `json:"loi_18_07_deadline_at"`
	CounterAIScore    int        `json:"counter_ai_score"`
	AIDisagreement    bool       `gorm:"default:false" json:"ai_disagreement"`
	InjectionDetected bool       `gorm:"default:false" json:"injection_detected"`
	Status            IncidentStatus `gorm:"default:'ACTIVE'" json:"status"`
	Mode              string         `gorm:"default:'STANDARD'" json:"mode"`
	Confidence        int            `json:"confidence"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
	AcknowledgedAt    *time.Time     `json:"acknowledged_at"`
	ClosedAt          *time.Time     `json:"closed_at"`
}

// ParseWorkflowSteps unmarshals the JSON text column into typed structs.
// Returns an empty slice (never nil) on any error so callers can range safely.
func (i *Incident) ParseWorkflowSteps() []WorkflowStepModel {
	var out []WorkflowStepModel
	if i.WorkflowSteps == "" {
		return out
	}
	_ = json.Unmarshal([]byte(i.WorkflowSteps), &out)
	return out
}

// MarshalWorkflowSteps serialises steps back into the text column.
func (i *Incident) MarshalWorkflowSteps(steps []WorkflowStepModel) error {
	b, err := json.Marshal(steps)
	if err != nil {
		return err
	}
	i.WorkflowSteps = string(b)
	return nil
}

// ParseEscalationChain returns the escalation chain as a string slice.
func (i *Incident) ParseEscalationChain() []string {
	var out []string
	if i.EscalationChain == "" {
		return out
	}
	_ = json.Unmarshal([]byte(i.EscalationChain), &out)
	return out
}

// ParseRegulatoryRefs returns the regulatory references as typed structs.
func (i *Incident) ParseRegulatoryRefs() []RegulatoryRefModel {
	var out []RegulatoryRefModel
	if i.RegulatoryRefs == "" {
		return out
	}
	_ = json.Unmarshal([]byte(i.RegulatoryRefs), &out)
	return out
}

// IsOverSLA reports whether the incident has breached its SLA window without
// being acknowledged. Returns false for incidents with no SLA set.
func (i *Incident) IsOverSLA() bool {
	if i.SLAMinutes <= 0 || i.AcknowledgedAt != nil {
		return false
	}
	deadline := i.CreatedAt.Add(time.Duration(i.SLAMinutes) * time.Minute)
	return time.Now().After(deadline)
}

// SLADeadline returns the absolute time by which the incident must be
// acknowledged, or zero if no SLA is configured.
func (i *Incident) SLADeadline() time.Time {
	if i.SLAMinutes <= 0 {
		return time.Time{}
	}
	return i.CreatedAt.Add(time.Duration(i.SLAMinutes) * time.Minute)
}

type AuditEvent struct {
	ID          string    `gorm:"primaryKey" json:"id"`
	IncidentID  string    `gorm:"index" json:"incident_id"`
	ActorIDHash string    `json:"actor_id_hash"`
	Action      string    `json:"action"`
	Payload     string    `gorm:"type:text" json:"payload"`
	PrevHash    string    `json:"prev_hash"`
	Hash        string    `json:"hash"`
	CreatedAt   time.Time `json:"created_at"`
}

type WhisperMonitoringWindow struct {
	ID                 string    `gorm:"primaryKey" json:"id"`
	IncidentID         string    `gorm:"index" json:"incident_id"`
	Department         string    `json:"department"`
	InstitutionID      string    `json:"institution_id"`
	OpenedAt           time.Time `json:"opened_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	Status             string    `gorm:"default:'ACTIVE'" json:"status"`
	CorrelatingSignals string    `gorm:"type:text" json:"correlating_signals"`
}

type PhishingCampaign struct {
	ID          string    `gorm:"primaryKey" json:"id"`
	NameFr      string    `json:"name_fr"`
	Category    string    `json:"category"`
	Signature   string    `gorm:"type:text" json:"signature"`
	ReportCount int       `gorm:"default:0" json:"report_count"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

type UnlockRequest struct {
	ID              string    `gorm:"primaryKey" json:"id"`
	IncidentID      string    `gorm:"index" json:"incident_id"`
	RequesterIDHash string    `json:"requester_id_hash"`
	ApprovedBy      string    `gorm:"type:text" json:"approved_by"`
	Status          string    `gorm:"default:'pending'" json:"status"`
	CreatedAt       time.Time `json:"created_at"`
}

type CrisisEvent struct {
	ID                string    `gorm:"primaryKey" json:"id"`
	Pattern           string    `json:"pattern"`
	IncidentCount     int       `json:"incident_count"`
	WindowMinutes     int       `json:"window_minutes"`
	TriggeredAt       time.Time `json:"triggered_at"`
	AffectedIncidents string    `gorm:"type:text" json:"affected_incidents"`
	Resolved          bool      `gorm:"default:false" json:"resolved"`
}

type User struct {
	ID             string    `gorm:"primaryKey" json:"id"`
	OrganizationID string    `gorm:"index" json:"organization_id,omitempty"`
	DepartmentID   string    `gorm:"index" json:"department_id,omitempty"`
	Email          string    `gorm:"uniqueIndex" json:"email"`
	Name           string    `json:"name"`
	PasswordHash   string    `json:"-"`
	Role           string    `json:"role"`
	Department     string    `json:"department"`
	Institution    string    `json:"institution"`
	CreatedAt      time.Time `json:"created_at"`
}

type Organization struct {
	ID          string    `gorm:"primaryKey" json:"id"`
	Name        string    `json:"name"`
	Slug        string    `gorm:"uniqueIndex" json:"slug"`
	OwnerUserID string    `gorm:"index" json:"owner_user_id"`
	CreatedAt   time.Time `json:"created_at"`
}

type Department struct {
	ID             string    `gorm:"primaryKey" json:"id"`
	OrganizationID string    `gorm:"index" json:"organization_id"`
	Name           string    `json:"name"`
	Code           string    `gorm:"index" json:"code"`
	CreatedAt      time.Time `json:"created_at"`
}

type DepartmentNotificationTarget struct {
	ID             string `gorm:"primaryKey" json:"id"`
	OrganizationID string `gorm:"index" json:"organization_id"`
	DepartmentID   string `gorm:"index" json:"department_id"`
	Channel        string `json:"channel"`
	Target         string `json:"target"`
	Enabled        bool   `gorm:"default:true" json:"enabled"`
	CreatedAt      time.Time `json:"created_at"`
}

type WhitelistDevice struct {
	ID             string `gorm:"primaryKey" json:"id"`
	MACAddress     string `gorm:"uniqueIndex" json:"mac_address"`
	IPAddress      string `json:"ip_address"`
	Vendor         string `json:"vendor"`
	Description    string `json:"description"`
	OrganizationID string `gorm:"index" json:"organization_id"`
	CreatedAt      time.Time `json:"created_at"`
}

type PhishingScan struct {
	ID          string `gorm:"primaryKey" json:"id"`
	Source       string `json:"source"`
	Sender       string `json:"sender"`
	MessageText  string `gorm:"type:text" json:"message_text"`
	IsThreat     bool   `gorm:"default:false" json:"is_threat"`
	Confidence   int    `json:"confidence"`
	AIReason     string `gorm:"type:text" json:"ai_reason"`
	IncidentID   string `gorm:"index" json:"incident_id,omitempty"`
	ScannedAt    time.Time `json:"scanned_at"`
}

type LogAnomaly struct {
	ID          string `gorm:"primaryKey" json:"id"`
	User        string `json:"user"`
	AnomalyType string `json:"anomaly_type"`
	Details     string `gorm:"type:text" json:"details"`
	Severity    string `json:"severity"`
	AIReason    string `gorm:"type:text" json:"ai_reason"`
	IncidentID  string `gorm:"index" json:"incident_id,omitempty"`
	ActionTaken string `json:"action_taken"`
	DetectedAt  time.Time `json:"detected_at"`
}

type NetworkDevice struct {
	ID           string `gorm:"primaryKey" json:"id"`
	IPAddress    string `gorm:"index" json:"ip_address"`
	MACAddress   string `gorm:"index" json:"mac_address"`
	Vendor       string `json:"vendor"`
	IsWhitelisted bool  `gorm:"default:false" json:"is_whitelisted"`
	IsIntruder   bool   `gorm:"default:false" json:"is_intruder"`
	IncidentID   string `gorm:"index" json:"incident_id,omitempty"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
}