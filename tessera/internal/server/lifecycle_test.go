package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/audit"
)

func (w *world) sql(query string, args ...any) {
	w.t.Helper()
	if _, err := w.s.db.(interface {
		Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	}).Exec(context.Background(), query, args...); err != nil {
		w.t.Fatal(err)
	}
}

// agentFor registers an agent with the given sponsor and logs it in.
func (w *world) agentFor(name, sponsor string, ceiling ...string) (string, *ecdsa.PrivateKey, string) {
	w.t.Helper()
	a, key := registerAgentFor(w.t, w.s, name, sponsor, ceiling...)
	rec := postToken(w.t, w.s, loginForm(w.t, key, a.ID, nil))
	if rec.Code != http.StatusOK {
		w.t.Fatalf("agent login: %d %s", rec.Code, rec.Body)
	}
	var tr tokenResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &tr)
	return a.ID, key, tr.AccessToken
}

// Phase 1f "done when": registering without a sponsor is rejected.
func TestRegisterRequiresSponsor(t *testing.T) {
	s := newDBServer(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub := jose.JSONWebKey{Key: &key.PublicKey}
	if rec := do(t, s, http.MethodPost, "/admin/users/usr_bob/offboard", testAdminToken, nil); rec.Code != 200 {
		t.Fatalf("offboard: %d %s", rec.Code, rec.Body)
	}
	for name, body := range map[string]map[string]any{
		"no sponsor":         {"name": "a", "public_jwk": pub, "scope_ceiling": []string{"mail:read"}},
		"empty sponsor":      {"name": "b", "sponsor": "", "public_jwk": pub, "scope_ceiling": []string{"mail:read"}},
		"sponsor not a user": {"name": "c", "sponsor": "someone@acme.com", "public_jwk": pub, "scope_ceiling": []string{"mail:read"}},
		"offboarded sponsor": {"name": "d", "sponsor": "usr_bob", "public_jwk": pub, "scope_ceiling": []string{"mail:read"}},
		"old owner field":    {"name": "e", "owner": "usr_alice", "public_jwk": pub, "scope_ceiling": []string{"mail:read"}},
		"expiry in the past": {"name": "f", "sponsor": "usr_alice", "public_jwk": pub, "scope_ceiling": []string{"mail:read"}, "expires_at": time.Now().Add(-time.Hour)},
	} {
		if rec := do(t, s, http.MethodPost, "/admin/agents", testAdminToken, body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	list := do(t, s, http.MethodGet, "/admin/agents", testAdminToken, nil)
	if strings.Contains(list.Body.String(), `"id"`) {
		t.Fatalf("an agent was registered: %s", list.Body)
	}
}

// Phase 1f "done when": an expired agent gets 401.
func TestExpiredAgent(t *testing.T) {
	w := newWorld(t)
	id, key, agentTok := w.agentFor("assistant", "usr_alice", "mail:read")
	w.sql("UPDATE agents SET expires_at = now() - interval '1 second' WHERE id = $1", id)

	if rec := postToken(t, w.s, loginForm(t, key, id, nil)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired agent login: %d %s", rec.Code, rec.Body)
	}
	if r := w.exchange(w.userToken, agentTok, testMailResource, ""); r.status != 400 {
		t.Fatalf("expired agent's token exchanged: %+v", r)
	}

	// Only the sponsor can recertify it, and then it works again.
	if rec := do(t, w.s, http.MethodPost, "/admin/agents/"+id+"/recertify", testAdminToken, map[string]any{"sponsor": "usr_bob"}); rec.Code != http.StatusForbidden {
		t.Fatalf("recertify by a non-sponsor: %d %s", rec.Code, rec.Body)
	}
	rec := do(t, w.s, http.MethodPost, "/admin/agents/"+id+"/recertify", testAdminToken, map[string]any{"sponsor": "usr_alice"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recertified_at"`) {
		t.Fatalf("recertify: %d %s", rec.Code, rec.Body)
	}
	if rec := postToken(t, w.s, loginForm(t, key, id, nil)); rec.Code != http.StatusOK {
		t.Fatalf("recertified agent login: %d %s", rec.Code, rec.Body)
	}
	entries, _ := w.s.auditLog.List(context.Background(), "", 100)
	found := false
	for _, e := range entries {
		found = found || (e.Event == audit.AgentRecertified && e.Subject == id)
	}
	if !found {
		t.Fatal("recertification not in the audit log")
	}
}

// Phase 1f "done when": offboarding a user makes all their agents' tokens fail.
func TestOffboardingKillsSponsoredAgents(t *testing.T) {
	w := newWorld(t)
	ts := httptest.NewServer(w.s)
	defer ts.Close()
	mail := w.mailServer(&tokencheck.Introspection{URL: ts.URL + "/introspect", Token: testIntrospectionToken, CacheTTL: time.Second})

	// Bob sponsors two agents; both act for alice. Alice sponsors a third.
	bob1, key1, tok1 := w.agentFor("bob-assistant", "usr_bob", "mail:read")
	_, _, tok2 := w.agentFor("bob-helper", "usr_bob", "mail:read")
	_, _, tok3 := w.agentFor("alice-assistant", "usr_alice", "mail:read")
	d1 := w.exchange(w.userToken, tok1, testMailResource, "").token
	d2 := w.exchange(w.userToken, tok2, testMailResource, "").token
	d3 := w.exchange(w.userToken, tok3, testMailResource, "").token
	for _, d := range []string{d1, d2, d3} {
		if _, err := mail.Validate(context.Background(), d, "mail:read"); err != nil {
			t.Fatalf("before offboarding: %v", err)
		}
	}

	start := time.Now()
	rec := do(t, w.s, http.MethodPost, "/admin/users/usr_bob/offboard", testAdminToken, nil)
	if rec.Code != 200 || strings.Count(rec.Body.String(), "agt_") != 2 {
		t.Fatalf("offboard: %d %s", rec.Code, rec.Body)
	}
	for _, d := range []string{d1, d2} {
		for {
			if _, err := mail.Validate(context.Background(), d, "mail:read"); errors.Is(err, tokencheck.ErrInvalidToken) {
				break
			}
			if time.Since(start) > 2*time.Second {
				t.Fatal("a sponsored agent's token still works 2s after offboarding its sponsor")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	t.Logf("offboarding reached the Mail server in %v", time.Since(start).Round(time.Millisecond))

	if _, err := mail.Validate(context.Background(), d3, "mail:read"); err != nil {
		t.Fatalf("an agent alice sponsors was hit by offboarding bob: %v", err)
	}
	if rec := postToken(t, w.s, loginForm(t, key1, bob1, nil)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("offboarded sponsor's agent logged in: %d", rec.Code)
	}
	// It stays revoked: re-enabling and recertifying are refused.
	if rec := do(t, w.s, http.MethodPost, "/admin/agents/"+bob1+"/enable", testAdminToken, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("re-enable an agent whose sponsor left: %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, w.s, http.MethodPost, "/admin/agents/"+bob1+"/recertify", testAdminToken, map[string]any{"sponsor": "usr_bob"}); rec.Code != http.StatusForbidden {
		t.Fatalf("recertify by an offboarded sponsor: %d", rec.Code)
	}

	entries, _ := w.s.auditLog.List(context.Background(), "", 100)
	var offboarded, revoked int
	for _, e := range entries {
		if e.Event == audit.UserOffboarded && e.Subject == "usr_bob" {
			offboarded++
		}
		if e.Event == audit.AgentRevoked && strings.Contains(e.Reason, "usr_bob offboarded") {
			revoked++
		}
	}
	if offboarded != 1 || revoked != 2 {
		t.Fatalf("audit: %d offboard, %d agent revocations", offboarded, revoked)
	}
}

// An offboarded user can't log in, keep a session, or keep tokens alive.
func TestOffboardedUserLosesAccess(t *testing.T) {
	w := newWorld(t)
	_, _, agentTok := w.agentFor("bob-assistant", "usr_bob", "mail:read")
	if rec := do(t, w.s, http.MethodPost, "/admin/users/usr_alice/offboard", testAdminToken, nil); rec.Code != 200 {
		t.Fatalf("offboard: %d", rec.Code)
	}
	if code, body := introspect(t, w.s, testIntrospectionToken, w.userToken); code != 200 || body["active"] != false {
		t.Fatalf("offboarded user's token still active: %v", body)
	}
	if r := w.exchange(w.userToken, agentTok, testMailResource, ""); r.status != 400 {
		t.Fatalf("offboarded user's token exchanged: %+v", r)
	}
	// The browser that logged alice in earlier is asked to sign in again
	// (no silent login from the old session)...
	f := newFlow(t, "mail:read", "")
	if p := w.b.get(f.authorizePath()); p.status != http.StatusOK || !strings.Contains(p.body, "Sign in to Tessera") {
		t.Fatalf("old session still works: %d %q", p.status, p.location)
	}
	// ...and her password no longer works.
	p := w.b.get(f.authorizePath())
	form := p.hidden()
	form.Set("username", "alice")
	form.Set("password", "password")
	if p := w.b.post("/authorize/login", form); p.status == http.StatusSeeOther {
		t.Fatal("offboarded user logged in")
	}
}

func TestAdminCreateUser(t *testing.T) {
	s := newDBServer(t)
	body := map[string]any{"username": "dave", "display_name": "Dave", "email": "dave@acme.com", "password": "correct-horse"}
	rec := do(t, s, http.MethodPost, "/admin/users", testAdminToken, body)
	if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), `"usr_`) || strings.Contains(rec.Body.String(), "correct-horse") {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, s, http.MethodPost, "/admin/users", testAdminToken, body); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate: %d", rec.Code)
	}
	for name, b := range map[string]map[string]any{
		"bad username":   {"username": "Dave!", "email": "c2@acme.com", "password": "correct-horse"},
		"bad email":      {"username": "dave2", "email": "Dave <c2@acme.com>", "password": "correct-horse"},
		"short password": {"username": "dave3", "email": "c3@acme.com", "password": "short"},
		"unknown field":  {"username": "dave4", "email": "c4@acme.com", "password": "correct-horse", "admin": true},
	} {
		if rec := do(t, s, http.MethodPost, "/admin/users", testAdminToken, b); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := do(t, s, http.MethodPost, "/admin/users", "", body); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no admin token: %d", rec.Code)
	}
}
