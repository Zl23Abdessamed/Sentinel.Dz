package seed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"

	"sentinel-dz/backend/internal/audit"
	"sentinel-dz/backend/internal/domain"
)

// Run idempotently inserts the demo dataset from spec §8 — Algerian
// institutions, named characters, phishing campaigns, and four pre-seeded
// active incidents (one of which will trigger Crisis Mode at the 5th vote).
// Calling Run() twice is safe: it skips rows whose IDs already exist.
//
// Production gate: Run() is a no-op unless the environment variable
// SENTINEL_SEED_DEMO=true is set. This prevents accidental seeding when
// the binary is deployed to a real environment that already has live data.
func Run(ctx context.Context, db *gorm.DB, chain *audit.Chain, salt string) error {
	if os.Getenv("SENTINEL_SEED_DEMO") != "true" {
		log.Printf("seed: SENTINEL_SEED_DEMO != true — skipping demo data (set SENTINEL_SEED_DEMO=true to seed)")
		return nil
	}
	log.Printf("seed: SENTINEL_SEED_DEMO=true — seeding demo dataset")

	if err := seedUsers(ctx, db); err != nil {
		return err
	}
	if err := seedCampaigns(ctx, db); err != nil {
		return err
	}
	if err := seedIncidents(ctx, db, chain, salt); err != nil {
		return err
	}
	return nil
}

func seedUsers(ctx context.Context, db *gorm.DB) error {
	users := []struct {
		ID, Email, Name, Role, Department, Institution, Password string
	}{
		{"usr-amel", "amel.benali@univ-alger.dz", "Amel Benali", "REPORTER", "Comptabilité", "Université d'Alger", "demo1234"},
		{"usr-rachid", "rachid.mansouri@univ-alger.dz", "Rachid Mansouri", "RSSI", "DSI", "Université d'Alger", "demo1234"},
		{"usr-dalila", "dalila.hamdi@univ-alger.dz", "Dalila Hamdi", "DPO", "Conformité", "Université d'Alger", "demo1234"},
		{"usr-mohamed", "mohamed.larbi@univ-alger.dz", "Mohamed Larbi", "HR_HEAD", "RH", "Université d'Alger", "demo1234"},
		{"usr-soc", "soc@univ-alger.dz", "Équipe SOC", "RESPONDER", "DSI", "Université d'Alger", "demo1234"},
	}
	for _, u := range users {
		var existing domain.User
		if err := db.WithContext(ctx).Where("id = ?", u.ID).First(&existing).Error; err == nil {
			continue
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(u.Password), bcrypt.DefaultCost)
		if err != nil {
			return err
		}
		if err := db.WithContext(ctx).Create(&domain.User{
			ID:           u.ID,
			Email:        u.Email,
			Name:         u.Name,
			Role:         u.Role,
			Department:   u.Department,
			Institution:  u.Institution,
			PasswordHash: string(hash),
			CreatedAt:    time.Now().UTC(),
		}).Error; err != nil {
			return err
		}
	}
	log.Printf("seed: %d demo users present", len(users))
	return nil
}

func seedCampaigns(ctx context.Context, db *gorm.DB) error {
	campaigns := []domain.PhishingCampaign{
		{ID: "camp-poste", NameFr: "Faux Algérie Poste — colis bloqué", Category: "delivery", Signature: "algerieposte|colis bloqué", ReportCount: 47, LastSeenAt: time.Now().UTC().Add(-12 * time.Hour)},
		{ID: "camp-ccp", NameFr: "Faux CCP — votre compte sera fermé", Category: "banking", Signature: "ccp|compte sera fermé", ReportCount: 31, LastSeenAt: time.Now().UTC().Add(-8 * time.Hour)},
		{ID: "camp-sonelgaz", NameFr: "Faux Sonelgaz — facture impayée", Category: "utility", Signature: "sonelgaz|facture impayée", ReportCount: 22, LastSeenAt: time.Now().UTC().Add(-30 * time.Hour)},
		{ID: "camp-esrs", NameFr: "Faux Ministère ESRS — mise à jour identifiants", Category: "ministry", Signature: "ministère esrs|identifiants", ReportCount: 14, LastSeenAt: time.Now().UTC().Add(-2 * time.Hour)},
		{ID: "camp-arpce", NameFr: "Faux ARPCE — vérification opérateur", Category: "telecom", Signature: "arpce|vérification opérateur", ReportCount: 8, LastSeenAt: time.Now().UTC().Add(-50 * time.Hour)},
	}
	for _, c := range campaigns {
		var existing domain.PhishingCampaign
		if err := db.WithContext(ctx).Where("id = ?", c.ID).First(&existing).Error; err == nil {
			continue
		}
		if err := db.WithContext(ctx).Create(&c).Error; err != nil {
			return err
		}
	}
	log.Printf("seed: %d phishing campaigns present", len(campaigns))
	return nil
}

func seedIncidents(ctx context.Context, db *gorm.DB, chain *audit.Chain, salt string) error {
	now := time.Now().UTC()
	hash := func(raw string) string {
		s := sha256.Sum256([]byte(raw + "|" + salt))
		return hex.EncodeToString(s[:])
	}

	wf, _ := json.Marshal([]map[string]any{
		{"step_fr": "Réinitialiser le mot de passe", "role": "RESPONDER", "sla_minutes": 15},
		{"step_fr": "Activer MFA", "role": "RESPONDER", "sla_minutes": 30},
	})
	esc, _ := json.Marshal([]string{"RESPONDER", "RSSI", "DPO"})
	regs, _ := json.Marshal([]map[string]any{
		{"law": "Loi 18-07", "article": "Art. 38", "jurisdiction": "Algérie / CNDP", "deadline_hours": 72},
	})

	type seedInc struct {
		ID, RawReporter, Title, Summary, Asset, Campaign string
		Cat                                              domain.IncidentCategory
		Sev                                              domain.Severity
		SLA                                              int
		Inst                                             string
		Status                                           domain.IncidentStatus
		MinutesAgo                                       int
	}
	rows := []seedInc{
		{"INC-2026-A7B3", "amel-seed", "Phishing Ministère ESRS — saisie identifiants", "Signalement P2 — campagne en cours.", "compte_o365", "Faux Ministère ESRS — mise à jour identifiants", domain.CategoryPhishing, domain.SeverityP2, 60, "Université d'Alger", domain.StatusActive, 9},
		{"INC-2026-A7B4", "karim-seed", "Perte d'une clé USB (notes étudiants)", "Signalement P3 — perte support amovible.", "usb_drive", "", domain.CategoryLostDevice, domain.SeverityP3, 240, "Université d'Oran", domain.StatusActive, 80},
		{"INC-2026-A7B5", "anon-seed", "Ransomware sur poste comptable", "Signalement P1 — confinement immédiat requis.", "poste_comptabilite", "", domain.CategoryRansomware, domain.SeverityP1, 15, "Banque Nationale d'Algérie", domain.StatusActive, 4},
		{"INC-2026-A7B6", "salima-seed", "Connexion M365 suspecte (Hanoï)", "Signalement P2 — connexion depuis l'Asie.", "compte_m365_salima", "", domain.CategorySuspiciousLogin, domain.SeverityP2, 120, "Ministère de la Santé", domain.StatusActive, 30},
		{"INC-2026-A7B7", "anon-seed-2", "Faux SMS CCP signalé", "Signalement P3 résolu.", "sms_ccp", "Faux CCP — votre compte sera fermé", domain.CategoryPhishing, domain.SeverityP3, 240, "CNAS", domain.StatusResolved, 1440},
	}
	for _, r := range rows {
		var existing domain.Incident
		if err := db.WithContext(ctx).Where("id = ?", r.ID).First(&existing).Error; err == nil {
			continue
		}
		inc := &domain.Incident{
			ID:                r.ID,
			ReporterIDHash:    hash(r.RawReporter),
			ReporterIDRaw:     r.RawReporter,
			Channel:           domain.ChannelWeb,
			Category:          r.Cat,
			Severity:          r.Sev,
			TitleFr:           r.Title,
			TitleAr:           r.Title,
			SummaryFr:         r.Summary,
			SummaryAr:         r.Summary,
			AffectedAssetID:   r.Asset,
			MatchedCampaign:   r.Campaign,
			SLAMinutes:        r.SLA,
			PlaybookID:        playbookFor(r.Cat, r.Sev),
			DecisionTreePath:  `["root","` + string(r.Cat) + `","` + string(r.Sev) + `"]`,
			GracePeriodFlag:   false,
			WorkflowSteps:     string(wf),
			EscalationChain:   string(esc),
			RegulatoryRefs:    string(regs),
			Loi1807Triggered:  r.Sev == domain.SeverityP1 || r.Sev == domain.SeverityP2,
			CounterAIScore:    85,
			Status:            r.Status,
			Mode:              "STANDARD",
			Confidence:        85,
			CreatedAt:         now.Add(-time.Duration(r.MinutesAgo) * time.Minute),
		}
		if r.Status == domain.StatusResolved {
			closed := now.Add(-time.Duration(r.MinutesAgo-60) * time.Minute)
			inc.ClosedAt = &closed
		}
		if err := db.WithContext(ctx).Create(inc).Error; err != nil {
			return err
		}
		// First audit event for each so Black Box has something to display.
		payload, _ := json.Marshal(map[string]any{"category": inc.Category, "severity": inc.Severity, "seeded": true})
		_, _ = chain.Append(ctx, inc.ID, hash(r.RawReporter), "REPORTED", payload)
	}
	log.Printf("seed: %d demo incidents present", len(rows))
	return nil
}

func playbookFor(cat domain.IncidentCategory, sev domain.Severity) string {
	switch cat {
	case domain.CategoryPhishing:
		return "phishing_p2"
	case domain.CategoryRansomware:
		return "ransomware_p1"
	case domain.CategoryLostDevice:
		return "lost_device_p3"
	case domain.CategorySuspiciousLogin, domain.CategoryAccountTakeover:
		return "suspicious_login_p2"
	case domain.CategoryCredentialLeak:
		return "credential_leak_p2"
	}
	return ""
}