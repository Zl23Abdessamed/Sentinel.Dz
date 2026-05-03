package decisiontree

import (
	"errors"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"sentinel-dz/backend/internal/domain"
)

// Node is one position in the YAML decision tree. Branch nodes have a Question
// + Yes/No subtrees; leaves have Category/Severity/Reason. Match is the list
// of keywords that select the Yes branch (case-insensitive substring match).
type Node struct {
	Question string                  `yaml:"question,omitempty"`
	Match    []string                `yaml:"match,omitempty"`
	Yes      *Node                   `yaml:"yes,omitempty"`
	No       *Node                   `yaml:"no,omitempty"`
	Category domain.IncidentCategory `yaml:"category,omitempty"`
	Severity domain.Severity         `yaml:"severity,omitempty"`
	Reason   string                  `yaml:"reason,omitempty"`
}

type Tree struct {
	Root *Node `yaml:"root"`
}

type Traverser struct {
	tree *Tree
}

// Load parses a YAML decision tree file. Returns an error if the file is
// missing or empty so the caller can fall back to a default path.
func Load(path string) (*Traverser, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var t Tree
	if err := yaml.Unmarshal(raw, &t); err != nil {
		return nil, err
	}
	if t.Root == nil {
		return nil, errors.New("decisiontree: empty tree")
	}
	return &Traverser{tree: &t}, nil
}

// Traverse walks the tree using keyword presence in lowercased text for the
// boolean Question branches. Returns the path of node labels visited (used
// by the UI <DecisionTreePathViewer>). Safe to call on a nil receiver — it
// returns a synthetic 3-element path so intake.go can keep flowing.
func (t *Traverser) Traverse(category domain.IncidentCategory, severity domain.Severity, text string) ([]string, error) {
	if t == nil || t.tree == nil || t.tree.Root == nil {
		return []string{"root", string(category), string(severity)}, nil
	}
	lower := strings.ToLower(text)
	var path []string
	cur := t.tree.Root
	for cur != nil {
		if cur.Question != "" {
			path = append(path, cur.Question)
			if matchesAny(cur.Match, lower) {
				cur = cur.Yes
			} else {
				cur = cur.No
			}
			continue
		}
		if cur.Category != "" {
			path = append(path, string(cur.Category))
		}
		if cur.Severity != "" {
			path = append(path, string(cur.Severity))
		}
		if cur.Reason != "" {
			path = append(path, cur.Reason)
		}
		return path, nil
	}
	if len(path) == 0 {
		path = []string{"root", string(category), string(severity)}
	}
	return path, nil
}

func matchesAny(needles []string, haystack string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(haystack, strings.ToLower(n)) {
			return true
		}
	}
	return false
}
