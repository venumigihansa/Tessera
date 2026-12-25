package mcpmail

import (
	"errors"
	"testing"
)

func TestClassify(t *testing.T) {
	stepUp := classify(&failure{status: 403,
		wwwAuth: []string{`Bearer error="insufficient_scope", scope="mail:draft", resource_metadata="http://x/.well-known/oauth-protected-resource"`},
		body:    []byte(`{"error":"insufficient_scope","error_description":"draft_email requires mail:draft"}`)})
	var su *StepUpError
	if !errors.As(stepUp, &su) || su.Scope != "mail:draft" {
		t.Fatalf("step-up: %v", stepUp)
	}
	denied := classify(&failure{status: 403, body: []byte(`{"error":"policy_denied","error_description":"external recipient"}`)})
	var d *DeniedError
	if !errors.As(denied, &d) || d.Code != "policy_denied" {
		t.Fatalf("denied: %v", denied)
	}
	// insufficient_scope without a scope: not a step-up (nothing to ask for).
	if err := classify(&failure{status: 403, body: []byte(`{"error":"insufficient_scope"}`)}); errors.As(err, &su) {
		t.Fatalf("step-up without scope: %v", err)
	}
	if err := classify(&failure{status: 401}); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("401: %v", err)
	}
}
