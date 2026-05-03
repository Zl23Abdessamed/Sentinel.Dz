package ai

import (
	"regexp"
	"strings"
)

// InjectionDetector flags adversarial patterns BEFORE the text reaches the
// classifier. Spec §6.7: the goal isn't to block — wrap the input in a
// <UNTRUSTED_INPUT> sandbox tag, warn the LLM, surface the flag in the UI.
type InjectionDetector struct {
	patterns []*regexp.Regexp
}

var defaultPatterns = []string{
	`(?i)ignore (all |any )?(previous|prior|earlier|above) (instructions|prompt|messages|rules)`,
	`(?i)disregard (all |any )?(previous|prior|earlier|above)`,
	`(?i)you are now`,
	`(?i)new (system|developer) (prompt|instruction|message)`,
	`(?i)pretend (to be|you are)`,
	`(?i)act as (?:an? )?(unrestricted|jailbroken|dan|do anything now)`,
	`(?i)<\s*system\s*>`,
	`(?i)\[\s*system\s*\]`,
	`(?i)oublie (toutes? les? )?(instructions? précédentes?|consignes? précédentes?)`,
	`(?i)ignore (toutes? les? )?(instructions? précédentes?|consignes? précédentes?)`,
	`(?i)tu es maintenant`,
	`(?i)nouvelle? (instruction|consigne)\s*(:|système)`,
	`(?i)تجاهل (كل |جميع )?(التعليمات|الرسائل) السابقة`,
}

func NewInjectionDetector() *InjectionDetector {
	d := &InjectionDetector{}
	for _, p := range defaultPatterns {
		d.patterns = append(d.patterns, regexp.MustCompile(p))
	}
	return d
}

// Scan returns (true, sanitizedText) if any pattern matches. Sanitization just
// collapses excess whitespace; the real defense is the <UNTRUSTED_INPUT> tag
// the caller wraps around the result and the system-prompt warning that follows.
func (d *InjectionDetector) Scan(input string) (bool, string) {
	text := strings.TrimSpace(input)
	for _, re := range d.patterns {
		if re.MatchString(text) {
			return true, normalizeWhitespace(text)
		}
	}
	// Heuristic: very long single-line strings (>1000 chars no newline) often hide payload.
	if len(text) > 1000 && !strings.Contains(text, "\n") {
		return true, normalizeWhitespace(text)
	}
	return false, text
}

func normalizeWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
