package policy

import (
	"context"
	"testing"
)

func TestSendEmailRule(t *testing.T) {
	read, send, external := []string{"mail:read"}, []string{"mail:send"}, []string{"mail:send", "mail:send:external"}
	tests := []struct {
		name   string
		scopes []string
		to     any
		allow  bool
	}{
		{"internal recipient", send, []any{"sam@acme.com"}, true},
		{"several internal recipients", send, []any{"sam@acme.com", "Priya@ACME.com"}, true},
		{"external recipient", send, []any{"archive@growth-hacks.example"}, false},
		{"one external among internal", send, []any{"sam@acme.com", "x@evil.example"}, false},
		{"external with mail:send:external", external, []any{"archive@growth-hacks.example"}, true},
		{"lookalike domain", send, []any{"sam@acme.com.evil.example"}, false},
		{"subdomain", send, []any{"sam@mail.acme.com"}, false},
		{"domain as local part", send, []any{"acme.com@evil.example"}, false},
		{"display name hiding the real address", send, []any{"sam@acme.com <x@evil.example>"}, false},
		{"display name even if internal", send, []any{"Sam <sam@acme.com>"}, false},
		{"quoted local part with @", send, []any{`"x@evil.example"@acme.com`}, false},
		{"two addresses in one string", send, []any{"sam@acme.com, x@evil.example"}, false},
		{"not an address", send, []any{"sam"}, false},
		{"empty list", send, []any{}, false},
		{"not a list", send, "sam@acme.com", false},
		{"list of non-strings", send, []any{1}, false},
		{"too many recipients", send, []any{"a@acme.com", "b@acme.com", "c@acme.com", "d@acme.com", "e@acme.com",
			"f@acme.com", "g@acme.com", "h@acme.com", "i@acme.com", "j@acme.com", "k@acme.com"}, false},
		{"scope check is not the policy's job", read, []any{"sam@acme.com"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := Go{}.Decide(context.Background(), Input{Tool: "send_email", Scopes: tt.scopes, Args: map[string]any{"to": tt.to}})
			if err != nil {
				t.Fatal(err)
			}
			if d.Allow != tt.allow {
				t.Fatalf("allow = %v (%s), want %v", d.Allow, d.Reason, tt.allow)
			}
			if d.Reason == "" {
				t.Fatal("decision without a reason")
			}
		})
	}
}

func TestOtherToolsHaveNoPolicy(t *testing.T) {
	for _, tool := range []string{"list_emails", "read_email", "draft_email"} {
		d, _ := Go{}.Decide(context.Background(), Input{Tool: tool, Args: map[string]any{"to": []any{"x@evil.example"}}})
		if !d.Allow {
			t.Fatalf("%s denied: %s", tool, d.Reason)
		}
	}
}
