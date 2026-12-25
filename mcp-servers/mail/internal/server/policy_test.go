package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

func sendArgs(to string) map[string]any {
	return map[string]any{"to": []string{to}, "subject": "hello", "body": "hi"}
}

// Attack table: an agent over the policy's hourly send limit gets 403.
func TestHourlySendLimit(t *testing.T) {
	e := newEnv(t)
	cs := e.connect(e.mint(tok{scope: "mail:send"}))
	for i := 1; i <= 5; i++ {
		if res, err := call(t, cs, "send_email", sendArgs("sam@acme.com"), nil); err != nil || res.IsError {
			t.Fatalf("send %d: %v %+v", i, err, res)
		}
	}
	resp := e.post(e.mint(tok{scope: "mail:send"}), callBody("send_email", sendArgs("sam@acme.com")))
	var body oauthError
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if resp.StatusCode != 403 || body.Error != "policy_denied" || !strings.Contains(body.Description, "limit of 5 emails per hour") {
		t.Fatalf("6th send: %d %+v", resp.StatusCode, body)
	}
	// The limit is per agent: another agent acting for the same user may still send.
	other := e.connect(e.mint(tok{scope: "mail:send", act: &tokencheck.Actor{Sub: "agt_other"}}))
	if res, err := call(t, other, "send_email", sendArgs("sam@acme.com"), nil); err != nil || res.IsError {
		t.Fatalf("other agent: %v %+v", err, res)
	}
}

// Racing requests can't beat the limit: counting, deciding and logging are
// atomic per agent.
func TestConcurrentSendsCannotBeatLimit(t *testing.T) {
	e := newEnv(t)
	token := e.mint(tok{scope: "mail:send", act: &tokencheck.Actor{Sub: "agt_racer"}})
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/mcp", strings.NewReader(callBody("send_email", sendArgs("sam@acme.com"))))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+token)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	log, _ := e.store.Decisions(context.Background(), "", 100)
	allowed := 0
	for _, d := range log {
		if d.ClientID == "agt_racer" && d.Decision == "allow" {
			allowed++
		}
	}
	if allowed != 5 {
		t.Fatalf("%d of 20 concurrent sends allowed, want 5", allowed)
	}
}

func TestDecisionLogRecordsPolicyVersion(t *testing.T) {
	e := newEnv(t)
	jti := randID()
	token := e.mint(tok{jti: jti, scope: "mail:read"})
	cs := e.connect(token)
	_, _ = call(t, cs, "list_emails", nil, nil)
	_ = e.post(token, callBody("send_email", sendArgs("sam@acme.com"))) // missing scope: policy not asked
	log, _ := e.store.Decisions(context.Background(), jti, 10)
	if len(log) != 2 || log[1].PolicyVersion != e.engine.Version() || log[0].PolicyVersion != "" {
		t.Fatalf("policy versions: %+v (engine %s)", log, e.engine.Version())
	}
}

func TestPolicyFailureFailsClosed(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "mail.rego"), []byte("package tessera.mail\ndecision := \"yes\"\n"), 0o644)
	e := newEnvWithPolicy(t, dir)
	resp := e.post(e.mint(tok{scope: "mail:send"}), callBody("send_email", sendArgs("sam@acme.com")))
	if resp.StatusCode != 500 {
		t.Fatalf("malformed policy decision: %d", resp.StatusCode)
	}
	if sent, _ := e.store.List(context.Background(), "usr_alice", "sent", false, 10); len(sent) != 0 {
		t.Fatal("mail sent while the policy was broken")
	}
}

// Phase 3 "done when": editing a policy file changes the decision without a
// rebuild or restart, and the decision log shows the new version.
func TestEditingPolicyChangesDecisionWithoutRestart(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(policyDir, "mail.rego"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "mail.rego")
	_ = os.WriteFile(file, src, 0o644)
	e := newEnvWithPolicy(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.engine.Watch(ctx, 20*time.Millisecond)

	jti := randID()
	token := e.mint(tok{jti: jti, scope: "mail:send"})
	cs := e.connect(token)
	if res, err := call(t, cs, "send_email", sendArgs("sam@acme.com"), nil); err != nil || res.IsError {
		t.Fatalf("before the edit: %v %+v", err, res)
	}
	v1 := e.engine.Version()

	// A security team lowers the limit to 1 email per hour.
	edited := strings.Replace(string(src), "max_sends_per_hour := 5", "max_sends_per_hour := 1", 1)
	if err := os.WriteFile(file, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for e.engine.Version() == v1 {
		if time.Now().After(deadline) {
			t.Fatal("policy not reloaded")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if res, err := call(t, cs, "send_email", sendArgs("sam@acme.com"), nil); err == nil && !res.IsError {
		t.Fatal("after the edit: second send still allowed")
	}

	log, _ := e.store.Decisions(context.Background(), jti, 10)
	if len(log) != 2 || log[1].PolicyVersion != v1 || log[0].PolicyVersion == v1 ||
		log[0].Decision != "deny" || !strings.Contains(log[0].Reason, "limit of 1") {
		t.Fatalf("decision log: %+v", log)
	}
	t.Logf("policy %s allowed, edited policy %s denied: %s", log[1].PolicyVersion, log[0].PolicyVersion, log[0].Reason)
}

// The policy sees normalized recipients: case doesn't change the decision.
func TestPolicySeesNormalizedRecipients(t *testing.T) {
	e := newEnv(t)
	cs := e.connect(e.mint(tok{scope: "mail:send"}))
	if res, err := call(t, cs, "send_email", sendArgs("Sam@ACME.com"), nil); err != nil || res.IsError {
		t.Fatalf("mixed-case internal address: %v %+v", err, res)
	}
}
