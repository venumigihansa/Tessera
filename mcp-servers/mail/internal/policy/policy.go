// Package policy decides whether a tool call is allowed, beyond the scope
// check. The rules live in Rego files (policies/ at the repo root) evaluated
// by OPA, embedded as a Go library. This package only builds the input,
// runs the query and reloads the files when they change.
package policy

import (
	"context"
	"fmt"
	"net/mail"
	"strings"
)

// Input is everything a policy may look at: who is calling (from the token),
// which tool, its arguments, and context the server looked up.
type Input struct {
	Subject  string         `json:"sub"`
	ClientID string         `json:"client_id"`
	Actors   []string       `json:"act"`
	Scopes   []string       `json:"scope"`
	Tool     string         `json:"tool"`
	Args     map[string]any `json:"args"`
	Context  map[string]any `json:"context"`
}

// Decision is a policy's answer. Reason is logged, and shown to the caller on
// deny. Version identifies the policy files that made the decision.
type Decision struct {
	Allow   bool   `json:"allow"`
	Reason  string `json:"reason"`
	Version string `json:"version"`
}

// Engine evaluates policies.
type Engine interface {
	Decide(ctx context.Context, in Input) (Decision, error)
	// Version identifies the currently loaded policy (a hash of its files).
	Version() string
}

// MaxRecipients bounds the "to" list of a message.
const MaxRecipients = 10

// Recipients validates a "to" argument (a JSON array of plain addresses such
// as "sam@acme.com") and returns the addresses, lower-cased. This is input
// validation, done in Go before the policy runs, so the policy sees exactly
// the addresses that will be used. Display names ("Sam <sam@evil.com>") are
// refused.
func Recipients(v any) ([]string, error) {
	var raw []string
	switch t := v.(type) {
	case []string:
		raw = t
	case []any:
		for _, x := range t {
			s, ok := x.(string)
			if !ok {
				return nil, fmt.Errorf("to must be a list of email addresses")
			}
			raw = append(raw, s)
		}
	default:
		return nil, fmt.Errorf("to must be a list of email addresses")
	}
	if len(raw) == 0 || len(raw) > MaxRecipients {
		return nil, fmt.Errorf("to must have 1-%d addresses", MaxRecipients)
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		a, err := mail.ParseAddress(s)
		if err != nil || a.Name != "" || a.Address != strings.TrimSpace(s) || strings.Count(a.Address, "@") != 1 {
			return nil, fmt.Errorf("%q is not a plain email address", s)
		}
		out = append(out, strings.ToLower(a.Address))
	}
	return out, nil
}
