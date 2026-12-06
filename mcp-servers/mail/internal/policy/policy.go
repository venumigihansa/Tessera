// Package policy decides whether a tool call is allowed, beyond the scope
// check. Phase 2 implements the rules in Go; Phase 3 replaces Go with OPA
// (Rego files in policies/) behind the same Engine interface.
package policy

import (
	"context"
	"fmt"
	"net/mail"
	"slices"
	"strings"
)

// Input is everything a policy may look at: who is calling (from the token),
// which tool, and its arguments.
type Input struct {
	Subject  string         `json:"sub"`
	ClientID string         `json:"client_id"`
	Actors   []string       `json:"act"`
	Scopes   []string       `json:"scope"`
	Tool     string         `json:"tool"`
	Args     map[string]any `json:"args"`
}

// Decision is a policy's answer. Reason is logged, and shown to the caller on deny.
type Decision struct {
	Allow  bool   `json:"allow"`
	Reason string `json:"reason"`
}

// Engine evaluates policies.
type Engine interface {
	Decide(ctx context.Context, in Input) (Decision, error)
}

const (
	// InternalDomain is the only domain mail may go to without ScopeExternal.
	InternalDomain = "acme.com"
	ScopeExternal  = "mail:send:external"
)

// Go is the Phase 2 engine: rules written in Go.
type Go struct{}

func (Go) Decide(_ context.Context, in Input) (Decision, error) {
	if in.Tool != "send_email" {
		return Decision{Allow: true, Reason: "no policy for this tool"}, nil
	}
	to, err := Recipients(in.Args["to"])
	if err != nil {
		return Decision{Allow: false, Reason: err.Error()}, nil
	}
	if slices.Contains(in.Scopes, ScopeExternal) {
		return Decision{Allow: true, Reason: "token has " + ScopeExternal}, nil
	}
	for _, addr := range to {
		if Domain(addr) != InternalDomain {
			return Decision{Allow: false, Reason: fmt.Sprintf(
				"sending to %s outside @%s requires %s", addr, InternalDomain, ScopeExternal)}, nil
		}
	}
	return Decision{Allow: true, Reason: "all recipients are @" + InternalDomain}, nil
}

// MaxRecipients bounds the "to" list of a message.
const MaxRecipients = 10

// Recipients validates a "to" argument (a JSON array of plain addresses such
// as "sam@acme.com") and returns the addresses. Display names
// ("Sam <sam@evil.com>") are refused so what the policy checks is exactly
// what gets stored.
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
		if err != nil || a.Name != "" || a.Address != strings.TrimSpace(s) {
			return nil, fmt.Errorf("%q is not a plain email address", s)
		}
		out = append(out, strings.ToLower(a.Address))
	}
	return out, nil
}

// Domain returns the lower-cased domain of an address.
func Domain(addr string) string {
	i := strings.LastIndexByte(addr, '@')
	if i < 0 {
		return ""
	}
	return strings.ToLower(addr[i+1:])
}
