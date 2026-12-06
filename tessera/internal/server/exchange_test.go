package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/tessera-agent-id/tessera/pkg/clientassertion"
	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

// world is a running Tessera with a logged-in user and registered agents.
type world struct {
	t         *testing.T
	s         *Server
	b         *browser
	userToken string // alice's token, aud = Tessera, consented: mail:read mail:draft
}

func newWorld(t *testing.T) *world {
	t.Helper()
	s := newDBServer(t)
	b := newBrowser(t, s)
	f := newFlow(t, "mail:read mail:draft", "") // no resource: aud = Tessera, ready to exchange
	tr, err := b.exchange(devClient, devRedirect, loginAndConsent(t, b, f, "alice"), f.pkce.Verifier, "")
	if err != nil {
		t.Fatal(err)
	}
	return &world{t: t, s: s, b: b, userToken: tr.AccessToken}
}

// agent registers an agent and returns its ID and a fresh agent token.
func (w *world) agent(name string, ceiling ...string) (string, string) {
	w.t.Helper()
	a, key := registerAgent(w.t, w.s, name, ceiling...)
	rec := postToken(w.t, w.s, loginForm(w.t, key, a.ID, nil))
	if rec.Code != http.StatusOK {
		w.t.Fatalf("agent login: %d %s", rec.Code, rec.Body)
	}
	var tr tokenResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &tr)
	return a.ID, tr.AccessToken
}

type exchangeResult struct {
	status int
	err    string
	desc   string
	token  string
	scope  string
}

func (w *world) exchange(subject, actor, resource, scope string) exchangeResult {
	w.t.Helper()
	form := url.Values{
		"grant_type":         {GrantTypeTokenExchange},
		"subject_token":      {subject},
		"subject_token_type": {TokenTypeAccessToken},
		"actor_token":        {actor},
		"actor_token_type":   {TokenTypeAccessToken},
		"resource":           {resource},
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	rec := postToken(w.t, w.s, form)
	var body struct {
		exchangeResponse
		oauthError
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code == http.StatusOK && body.IssuedTokenType != TokenTypeAccessToken {
		w.t.Fatalf("missing issued_token_type: %s", rec.Body)
	}
	return exchangeResult{rec.Code, body.Error, body.Description, body.AccessToken, body.Scope}
}

// mailServer is how the Phase 2 Mail server will validate tokens.
func (w *world) mailServer(revocation tokencheck.RevocationChecker) *tokencheck.Validator {
	v, err := tokencheck.New(tokencheck.Config{
		Issuer: testIssuer, Audience: testMailResource, Keys: w.s.keys.PublicKeys(),
		RequireActor: true, Revocation: revocation,
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

func TestTokenExchange(t *testing.T) {
	w := newWorld(t)
	agentID, agentTok := w.agent("assistant", "mail:read", "mail:send")

	// ceiling {read, send} ∩ consent {read, draft} = {read}
	res := w.exchange(w.userToken, agentTok, testMailResource, "")
	if res.status != http.StatusOK || res.scope != "mail:read" {
		t.Fatalf("exchange: %+v", res)
	}
	c, err := w.mailServer(nil).Validate(context.Background(), res.token, "mail:read")
	if err != nil {
		t.Fatalf("Mail server rejects the delegated token: %v", err)
	}
	if c.Subject != "usr_alice" || c.ClientID != agentID || c.Act == nil || c.Act.Sub != agentID || c.Act.Act != nil {
		t.Fatalf("want sub=alice, act={%s}: %+v act=%+v", agentID, c, c.Act)
	}
	userClaims, _ := w.s.selfTokens.Validate(context.Background(), w.userToken)
	if c.Expiry.Time().After(userClaims.Expiry.Time()) {
		t.Fatal("delegated token outlives the user token it came from")
	}

	// Asking for more than ceiling ∩ consent is denied, not trimmed.
	for _, sc := range []string{"mail:send", "mail:draft", "mail:read mail:send:external"} {
		if r := w.exchange(w.userToken, agentTok, testMailResource, sc); r.status != 400 || r.err != errInvalidScope {
			t.Fatalf("scope %q: want invalid_scope, got %+v", sc, r)
		}
	}
}

// Attack table: the agent uses the user's token directly instead of exchanging it.
func TestUserTokenRejectedAtMailServer(t *testing.T) {
	w := newWorld(t)
	mail := w.mailServer(nil)
	// aud = Tessera: wrong audience for the Mail server.
	if _, err := mail.Validate(context.Background(), w.userToken); !errors.Is(err, tokencheck.ErrInvalidToken) {
		t.Fatalf("user token (aud Tessera) at Mail: %v", err)
	}
	// Even a user token minted for the Mail server lacks act, so it's refused.
	f := newFlow(t, "mail:read", testMailResource)
	p := w.b.get(f.authorizePath())
	code, err := f.callback(t, p)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := w.b.exchange(devClient, devRedirect, code, f.pkce.Verifier, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mail.Validate(context.Background(), tr.AccessToken); !errors.Is(err, tokencheck.ErrInvalidToken) || !strings.Contains(err.Error(), "missing act") {
		t.Fatalf("user token (aud Mail) without act: want missing act, got %v", err)
	}
}

func TestDelegationChain(t *testing.T) {
	w := newWorld(t)
	_, aTok := w.agent("planner", "mail:read", "mail:draft")
	_, bTok := w.agent("writer", "mail:read", "mail:draft", "mail:send", "mail:send:external")
	_, cTok := w.agent("checker", "mail:read", "mail:draft")
	_, dTok := w.agent("extra", "mail:read")

	// A gets a token it may delegate further (aud = Tessera), narrowed to read.
	a := w.exchange(w.userToken, aTok, testIssuer, "mail:read")
	if a.status != 200 {
		t.Fatalf("A: %+v", a)
	}

	// "Done when": a sub-agent trying to escalate is denied. B has a broad
	// ceiling but A only holds mail:read.
	for _, sc := range []string{"mail:draft", "mail:send", "mail:read mail:send:external"} {
		if r := w.exchange(a.token, bTok, testMailResource, sc); r.status != 400 || r.err != errInvalidScope {
			t.Fatalf("sub-agent escalation to %q: want invalid_scope, got %+v", sc, r)
		}
	}

	// B, C: allowed, chain grows; scopes never exceed A's.
	b := w.exchange(a.token, bTok, testIssuer, "")
	if b.status != 200 || b.scope != "mail:read" {
		t.Fatalf("B: %+v", b)
	}
	c := w.exchange(b.token, cTok, testMailResource, "")
	if c.status != 200 || c.scope != "mail:read" {
		t.Fatalf("C: %+v", c)
	}
	claims, err := w.mailServer(nil).Validate(context.Background(), c.token)
	if err != nil {
		t.Fatal(err)
	}
	if chain := claims.Act.Chain(); len(chain) != 3 {
		t.Fatalf("chain = %q, want 3 actors", chain)
	}

	// Depth 4 is refused.
	c2 := w.exchange(b.token, cTok, testIssuer, "")
	if d := w.exchange(c2.token, dTok, testMailResource, ""); d.status != 400 || !strings.Contains(d.desc, "too deep") {
		t.Fatalf("depth 4: %+v", d)
	}
	// An agent can't appear twice in its own chain.
	if r := w.exchange(b.token, aTok, testMailResource, ""); r.status != 400 || !strings.Contains(r.desc, "already in the delegation chain") {
		t.Fatalf("A again: %+v", r)
	}
}

func TestTokenExchangeRejections(t *testing.T) {
	w := newWorld(t)
	agentID, agentTok := w.agent("assistant", "mail:read")
	_, otherTok := w.agent("other", "mail:read")
	mailTok := w.exchange(w.userToken, agentTok, testMailResource, "").token

	tests := []struct {
		name               string
		subject, actor     string
		resource, wantCode string
	}{
		{"agent token as subject (not about a user)", otherTok, agentTok, testMailResource, errInvalidRequest},
		{"user token as actor", w.userToken, w.userToken, testMailResource, errInvalidRequest},
		{"delegated token as actor", w.userToken, mailTok, testMailResource, errInvalidRequest},
		{"subject with aud = Mail (not exchangeable)", mailTok, otherTok, testMailResource, errInvalidRequest},
		{"garbage subject", "not-a-token", agentTok, testMailResource, errInvalidRequest},
		{"unknown resource", w.userToken, agentTok, "http://evil.test", errInvalidTarget},
		{"missing actor", w.userToken, "", testMailResource, errInvalidRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if r := w.exchange(tt.subject, tt.actor, tt.resource, ""); r.status != 400 || r.err != tt.wantCode {
				t.Fatalf("want 400 %s, got %+v", tt.wantCode, r)
			}
		})
	}

	t.Run("disabled agent with an unexpired token", func(t *testing.T) {
		do(t, w.s, http.MethodPost, "/admin/agents/"+agentID+"/disable", testAdminToken, nil)
		if r := w.exchange(w.userToken, agentTok, testMailResource, ""); r.status != 400 {
			t.Fatalf("want denial, got %+v", r)
		}
	})
}

// Phase 1e "done when": revoking an agent makes its tokens fail at the Mail
// server within about 2 seconds.
func TestKillSwitchReachesMailServer(t *testing.T) {
	w := newWorld(t)
	ts := httptest.NewServer(w.s)
	defer ts.Close()
	agentID, agentTok := w.agent("assistant", "mail:read")
	delegated := w.exchange(w.userToken, agentTok, testMailResource, "").token

	mail := w.mailServer(&tokencheck.Introspection{URL: ts.URL + "/introspect", Token: testIntrospectionToken, CacheTTL: time.Second})
	if _, err := mail.Validate(context.Background(), delegated, "mail:read"); err != nil {
		t.Fatalf("before revoke: %v", err)
	}

	start := time.Now()
	if rec := do(t, w.s, http.MethodPost, "/admin/agents/"+agentID+"/revoke", testAdminToken, nil); rec.Code != 200 {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}
	for {
		_, err := mail.Validate(context.Background(), delegated, "mail:read")
		if errors.Is(err, tokencheck.ErrInvalidToken) {
			break
		}
		if time.Since(start) > 2*time.Second {
			t.Fatal("delegated token still accepted 2s after the kill switch")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("kill switch reached the Mail server in %v", time.Since(start).Round(time.Millisecond))

	// The agent can't log in again, and its old agent token can't be exchanged.
	if r := w.exchange(w.userToken, agentTok, testMailResource, ""); r.status != 400 {
		t.Fatalf("revoked agent's token exchanged: %+v", r)
	}
}

func introspect(t *testing.T, s *Server, bearer, tok string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/introspect", strings.NewReader(url.Values{"token": {tok}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	var m map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &m)
	return rec.Code, m
}

func TestIntrospection(t *testing.T) {
	w := newWorld(t)
	agentID, agentTok := w.agent("assistant", "mail:read")
	delegated := w.exchange(w.userToken, agentTok, testMailResource, "").token

	if code, _ := introspect(t, w.s, "", delegated); code != http.StatusUnauthorized {
		t.Fatalf("no credential: %d", code)
	}
	if code, _ := introspect(t, w.s, "wrong", delegated); code != http.StatusUnauthorized {
		t.Fatalf("wrong credential: %d", code)
	}
	code, m := introspect(t, w.s, testIntrospectionToken, delegated)
	if code != 200 || m["active"] != true || m["sub"] != "usr_alice" || m["client_id"] != agentID {
		t.Fatalf("active token: %d %v", code, m)
	}
	if act, _ := m["act"].(map[string]any); act["sub"] != agentID {
		t.Fatalf("act missing from introspection: %v", m)
	}
	_, m = introspect(t, w.s, testIntrospectionToken, "garbage")
	if len(m) != 1 || m["active"] != false {
		t.Fatalf("inactive tokens must reveal nothing but active=false: %v", m)
	}
}

func revoke(t *testing.T, s *Server, form url.Values) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec.Code
}

func TestRevocationEndpoint(t *testing.T) {
	w := newWorld(t)
	a, key := registerAgent(t, w.s, "assistant", "mail:read")
	var agentTok tokenResponse
	_ = json.Unmarshal(postToken(t, w.s, loginForm(t, key, a.ID, nil)).Body.Bytes(), &agentTok)

	// Another client can't revoke alice's token.
	if code := revoke(t, w.s, url.Values{"client_id": {"agent-app"}, "token": {w.userToken}}); code != 400 {
		t.Fatalf("revoke by the wrong client: %d", code)
	}
	if code := revoke(t, w.s, url.Values{"client_id": {"nope"}, "token": {w.userToken}}); code != 401 {
		t.Fatalf("unknown client: %d", code)
	}
	// Invalid tokens: 200, nothing to do (RFC 7009 §2.2).
	if code := revoke(t, w.s, url.Values{"client_id": {devClient}, "token": {"garbage"}}); code != 200 {
		t.Fatalf("garbage token: %d", code)
	}

	// The client the token was issued to revokes it.
	if code := revoke(t, w.s, url.Values{"client_id": {devClient}, "token": {w.userToken}}); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if _, m := introspect(t, w.s, testIntrospectionToken, w.userToken); m["active"] != false {
		t.Fatal("revoked token still active")
	}
	if r := w.exchange(w.userToken, agentTok.AccessToken, testMailResource, ""); r.status != 400 {
		t.Fatalf("revoked user token exchanged: %+v", r)
	}

	// An agent revokes its own token, authenticating with private_key_jwt.
	assertion, _ := clientassertion.New(key, a.ID, testIssuer)
	if code := revoke(t, w.s, url.Values{"client_assertion_type": {clientassertion.Type}, "client_assertion": {assertion}, "token": {agentTok.AccessToken}}); code != 200 {
		t.Fatalf("agent self-revoke: %d", code)
	}
	if _, m := introspect(t, w.s, testIntrospectionToken, agentTok.AccessToken); m["active"] != false {
		t.Fatal("agent token still active after revoke")
	}
}

// RFC 9700 §4.2.4: when a code is reused, the token issued from it is revoked.
func TestCodeReuseRevokesFirstToken(t *testing.T) {
	s := newDBServer(t)
	b := newBrowser(t, s)
	f := newFlow(t, "mail:read", "")
	code := loginAndConsent(t, b, f, "alice")
	first, err := b.exchange(devClient, devRedirect, code, f.pkce.Verifier, "")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = b.exchange(devClient, devRedirect, code, f.pkce.Verifier, "") // the attacker's replay
	if _, m := introspect(t, s, testIntrospectionToken, first.AccessToken); m["active"] != false {
		t.Fatal("token from a reused code must be revoked")
	}
}

func TestAuditTrail(t *testing.T) {
	w := newWorld(t)
	agentID, agentTok := w.agent("assistant", "mail:read")
	ex := w.exchange(w.userToken, agentTok, testMailResource, "")
	w.exchange(w.userToken, agentTok, testMailResource, "mail:send") // denied
	do(t, w.s, http.MethodPost, "/admin/agents/"+agentID+"/revoke", testAdminToken, nil)

	claims, _ := w.mailServer(nil).Validate(context.Background(), ex.token)
	rec := do(t, w.s, http.MethodGet, "/admin/audit?jti="+claims.ID, testAdminToken, nil)
	var list struct {
		Entries []struct {
			Event, Decision, Sub, ClientID string
			Actors                         []string
		}
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Entries) != 1 || list.Entries[0].Event != "token.exchanged" || list.Entries[0].Sub != "usr_alice" ||
		len(list.Entries[0].Actors) != 1 || list.Entries[0].Actors[0] != agentID {
		t.Fatalf("audit entry for the delegated token's jti: %s", rec.Body)
	}

	all := do(t, w.s, http.MethodGet, "/admin/audit?limit=100", testAdminToken, nil).Body.String()
	for _, ev := range []string{`"event":"token.issued"`, `"event":"token.exchanged"`, `"event":"token.denied"`, `"event":"agent.revoked"`, `"event":"agent.registered"`} {
		if !strings.Contains(all, ev) {
			t.Fatalf("audit log missing %s", ev)
		}
	}

	if rec := do(t, w.s, http.MethodGet, "/admin/audit/verify", testAdminToken, nil); !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("verify: %s", rec.Body)
	}
	// Tampering detection itself is tested in tessera/internal/audit.
}

// "User consent" in the scope formula is the consents table, read at exchange
// time, not just a copy of the user token's scopes. If consent shrinks after
// login (e.g. future withdrawal), exchanges shrink with it.
func TestExchangeUsesCurrentConsent(t *testing.T) {
	w := newWorld(t)
	_, agentTok := w.agent("assistant", "mail:read", "mail:draft")
	if _, err := w.s.db.(interface {
		Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	}).Exec(context.Background(), "UPDATE consents SET scopes = '{mail:read}' WHERE user_id = 'usr_alice'"); err != nil {
		t.Fatal(err)
	}
	if r := w.exchange(w.userToken, agentTok, testMailResource, ""); r.status != 200 || r.scope != "mail:read" {
		t.Fatalf("want only the still-consented mail:read, got %+v", r)
	}
	if r := w.exchange(w.userToken, agentTok, testMailResource, "mail:draft"); r.status != 400 || r.err != errInvalidScope {
		t.Fatalf("withdrawn mail:draft must be denied, got %+v", r)
	}
}
