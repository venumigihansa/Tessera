package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/tester"
)

// RepoPolicies is the policies/ directory at the repo root.
const RepoPolicies = "../../../../policies"

// The Rego unit tests (policies/*_test.rego) also run with `go test`, so CI
// runs them on every push.
func TestRegoUnitTests(t *testing.T) {
	results, err := tester.Run(context.Background(), RepoPolicies)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) == 0 {
		t.Fatal("no Rego tests found")
	}
	for _, r := range results {
		if r.Fail || r.Error != nil {
			t.Errorf("%s.%s failed: %v", r.Package, r.Name, r.Error)
		}
	}
}

func load(t *testing.T, dir string) *OPA {
	t.Helper()
	o, err := LoadOPA(context.Background(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func send(to []string, scopes []string, sendsLastHour int) Input {
	return Input{Subject: "usr_alice", ClientID: "agt_x", Actors: []string{"agt_x"}, Scopes: scopes, Tool: "send_email",
		Args: map[string]any{"to": to}, Context: map[string]any{"sends_last_hour": sendsLastHour}}
}

func TestRepoPolicyThroughEngine(t *testing.T) {
	o := load(t, RepoPolicies)
	sendOnly, external := []string{"mail:send"}, []string{"mail:send", "mail:send:external"}
	tests := []struct {
		name  string
		in    Input
		allow bool
	}{
		{"internal", send([]string{"sam@acme.com"}, sendOnly, 0), true},
		{"external", send([]string{"archive@growth-hacks.example"}, sendOnly, 0), false},
		{"external with scope", send([]string{"archive@growth-hacks.example"}, external, 0), true},
		{"lookalike domain", send([]string{"sam@acme.com.evil.example"}, sendOnly, 0), false},
		{"4 sent this hour", send([]string{"sam@acme.com"}, sendOnly, 4), true},
		{"5 sent this hour", send([]string{"sam@acme.com"}, sendOnly, 5), false},
		{"list_emails", Input{Tool: "list_emails", Scopes: []string{"mail:read"}}, true},
		{"missing context counts as allowed for other tools", Input{Tool: "read_email"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := o.Decide(context.Background(), tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if d.Allow != tt.allow || d.Reason == "" || d.Version != o.Version() || !strings.HasPrefix(d.Version, "sha256:") {
				t.Fatalf("got %+v, want allow=%v", d, tt.allow)
			}
		})
	}
}

func TestRecipients(t *testing.T) {
	ok := map[string][]any{
		"one":        {"sam@acme.com"},
		"lower-case": {"Sam@ACME.com"},
	}
	for name, to := range ok {
		if _, err := Recipients(to); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, _ := Recipients([]any{"Sam@ACME.com"}); got[0] != "sam@acme.com" {
		t.Errorf("not lower-cased: %v", got)
	}
	bad := map[string]any{
		"display name hiding the address": []any{"sam@acme.com <x@evil.example>"},
		"display name":                    []any{"Sam <sam@acme.com>"},
		"quoted local part with @":        []any{`"x@evil.example"@acme.com`},
		"two in one string":               []any{"sam@acme.com, x@evil.example"},
		"not an address":                  []any{"sam"},
		"empty":                           []any{},
		"not a list":                      "sam@acme.com",
		"non-strings":                     []any{1},
		"too many":                        []any{"a@acme.com", "b@acme.com", "c@acme.com", "d@acme.com", "e@acme.com", "f@acme.com", "g@acme.com", "h@acme.com", "i@acme.com", "j@acme.com", "k@acme.com"},
	}
	for name, to := range bad {
		if got, err := Recipients(to); err == nil {
			t.Errorf("%s: accepted as %v", name, got)
		}
	}
}

// copyPolicy copies the repo's policy into a temp dir the test may edit.
func copyPolicy(t *testing.T) (dir, file string, content string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(RepoPolicies, "mail.rego"))
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	file = filepath.Join(dir, "mail.rego")
	if err := os.WriteFile(file, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, file, string(b)
}

func edit(t *testing.T, file, content, old, new string) string {
	t.Helper()
	if !strings.Contains(content, old) {
		t.Fatalf("policy has no %q", old)
	}
	content = strings.Replace(content, old, new, 1)
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return content
}

// Phase 3 "done when": editing a policy file changes the decision without a
// rebuild, and the decision carries the new version.
func TestEditingPolicyChangesDecision(t *testing.T) {
	dir, file, content := copyPolicy(t)
	o := load(t, dir)
	in := send([]string{"sam@acme.com"}, []string{"mail:send"}, 2)

	before, _ := o.Decide(context.Background(), in)
	if !before.Allow {
		t.Fatalf("before: %+v", before)
	}
	edit(t, file, content, "max_sends_per_hour := 5", "max_sends_per_hour := 2")
	if changed, err := o.Reload(context.Background()); err != nil || !changed {
		t.Fatalf("reload: %v %v", changed, err)
	}
	after, _ := o.Decide(context.Background(), in)
	if after.Allow || !strings.Contains(after.Reason, "limit of 2") || after.Version == before.Version {
		t.Fatalf("after: %+v (before %+v)", after, before)
	}
	if changed, _ := o.Reload(context.Background()); changed {
		t.Fatal("unchanged files reloaded")
	}
}

func TestBrokenEditKeepsPreviousPolicy(t *testing.T) {
	dir, file, content := copyPolicy(t)
	o := load(t, dir)
	v1 := o.Version()
	edit(t, file, content, "max_sends_per_hour := 5", "max_sends_per_hour := ")
	if _, err := o.Reload(context.Background()); err == nil {
		t.Fatal("broken policy accepted")
	}
	d, err := o.Decide(context.Background(), send([]string{"x@evil.example"}, []string{"mail:send"}, 0))
	if err != nil || d.Allow || d.Version != v1 {
		t.Fatalf("after a broken edit: %+v %v (want the old policy, %s)", d, err, v1)
	}
}

func TestNoPolicyRefusesToLoad(t *testing.T) {
	if _, err := LoadOPA(context.Background(), t.TempDir(), nil); err == nil {
		t.Fatal("loaded an empty policy directory")
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "mail.rego"), []byte("package tessera.mail\nthis is not rego"), 0o644)
	if _, err := LoadOPA(context.Background(), dir, nil); err == nil {
		t.Fatal("loaded a policy that doesn't compile")
	}
}

func TestMalformedDecisionFailsClosed(t *testing.T) {
	for name, src := range map[string]string{
		"no decision rule":    "package tessera.mail\nx := 1\n",
		"decision not object": "package tessera.mail\ndecision := true\n",
		"allow not a bool":    "package tessera.mail\ndecision := {\"allow\": \"yes\", \"reason\": \"r\"}\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, "mail.rego"), []byte(src), 0o644)
			o := load(t, dir)
			if d, err := o.Decide(context.Background(), send([]string{"sam@acme.com"}, nil, 0)); err == nil {
				t.Fatalf("got %+v without an error", d)
			}
		})
	}
}
