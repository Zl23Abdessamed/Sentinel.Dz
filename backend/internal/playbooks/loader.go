package playbooks

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"sentinel-dz/backend/internal/domain"
)

type Step struct {
	StepFr     string `yaml:"step_fr" json:"step_fr"`
	Role       string `yaml:"role" json:"role"`
	SLAMinutes int    `yaml:"sla_minutes" json:"sla_minutes"`
	Automation string `yaml:"automation,omitempty" json:"automation,omitempty"`
}

type Applies struct {
	Category string `yaml:"category" json:"category"`
	Severity string `yaml:"severity" json:"severity"`
}

type Playbook struct {
	ID             string    `yaml:"id" json:"id"`
	NameFr         string    `yaml:"name_fr" json:"name_fr"`
	Version        string    `yaml:"version" json:"version"`
	DescriptionFr  string    `yaml:"description_fr" json:"description_fr"`
	AppliesTo      []Applies `yaml:"applies_to" json:"applies_to"`
	Steps          []Step    `yaml:"steps" json:"steps"`
	RegulatoryRefs []string  `yaml:"regulatory_refs" json:"regulatory_refs"`
}

type Loader struct {
	mu        sync.RWMutex
	playbooks []Playbook
}

func New() *Loader {
	return &Loader{}
}

// LoadDir reads every *.yaml in dir as a Playbook. A missing file is fatal so
// the demo never silently runs without playbooks.
func (l *Loader) LoadDir(dir string) error {
	matches, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return err
	}
	loaded := make([]Playbook, 0, len(matches))
	for _, m := range matches {
		raw, err := os.ReadFile(m)
		if err != nil {
			return err
		}
		var p Playbook
		if err := yaml.Unmarshal(raw, &p); err != nil {
			return err
		}
		if p.ID == "" {
			p.ID = strings.TrimSuffix(filepath.Base(m), ".yaml")
		}
		loaded = append(loaded, p)
	}
	l.mu.Lock()
	l.playbooks = loaded
	l.mu.Unlock()
	return nil
}

// SelectFor returns the ID of the best-matching playbook, or "" if none match.
// Exact (category+severity) match wins; falls back to category-only match;
// "*" wildcard severity also matches.
func (l *Loader) SelectFor(category domain.IncidentCategory, severity domain.Severity) string {
	if l == nil {
		return ""
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	cat := strings.ToUpper(string(category))
	sev := strings.ToUpper(string(severity))
	// Pass 1 — exact (category, severity) match wins.
	for _, p := range l.playbooks {
		for _, a := range p.AppliesTo {
			if strings.ToUpper(strings.TrimSpace(a.Category)) == cat &&
				strings.ToUpper(strings.TrimSpace(a.Severity)) == sev {
				return p.ID
			}
		}
	}
	// Pass 2 — wildcard severity (e.g. coordinated phishing, severity "*").
	for _, p := range l.playbooks {
		for _, a := range p.AppliesTo {
			if strings.ToUpper(strings.TrimSpace(a.Category)) == cat &&
				strings.ToUpper(strings.TrimSpace(a.Severity)) == "*" {
				return p.ID
			}
		}
	}
	// Pass 3 — category-only fallback.
	for _, p := range l.playbooks {
		for _, a := range p.AppliesTo {
			if strings.ToUpper(strings.TrimSpace(a.Category)) == cat {
				return p.ID
			}
		}
	}
	return ""
}

// Get returns the full Playbook by ID for inline rendering on the UI.
func (l *Loader) Get(id string) (Playbook, bool) {
	if l == nil {
		return Playbook{}, false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, p := range l.playbooks {
		if p.ID == id {
			return p, true
		}
	}
	return Playbook{}, false
}

// All returns every loaded playbook (used by /api/playbooks listing).
func (l *Loader) All() []Playbook {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]Playbook, len(l.playbooks))
	copy(out, l.playbooks)
	return out
}
