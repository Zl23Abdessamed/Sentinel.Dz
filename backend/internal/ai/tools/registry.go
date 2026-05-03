package tools

import (
	"context"
	"encoding/json"
)

// ExecuteFunc is the runtime implementation of a tool. It receives raw JSON
// arguments (already validated against Schema by the LLM) and returns the
// tool's result as a JSON-encoded string ready to be passed back to the model.
type ExecuteFunc func(ctx context.Context, args json.RawMessage) (string, error)

// Tool is one callable function exposed to the agent. Schema is a JSON Schema
// for the function parameters in the OpenAI/Groq function-calling format.
type Tool struct {
	Name        string
	Description string
	Schema      map[string]any
	Execute     ExecuteFunc
}

// Registry holds the live set of tools the agent loop can dispatch to.
type Registry struct {
	tools map[string]Tool
}

func NewRegistry(ts ...Tool) *Registry {
	r := &Registry{tools: make(map[string]Tool, len(ts))}
	for _, t := range ts {
		r.tools[t.Name] = t
	}
	return r
}

func (r *Registry) Get(name string) (Tool, bool) {
	if r == nil {
		return Tool{}, false
	}
	t, ok := r.tools[name]
	return t, ok
}

func (r *Registry) All() []Tool {
	if r == nil {
		return nil
	}
	out := make([]Tool, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t)
	}
	return out
}
