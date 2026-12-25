package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/tessera-agent-id/tessera/pkg/clientassertion"
	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/agents"
	"github.com/tessera-agent-id/tessera/tessera/internal/audit"
	"github.com/tessera-agent-id/tessera/tessera/internal/authcode"
	"github.com/tessera-agent-id/tessera/tessera/internal/clientauth"
	"github.com/tessera-agent-id/tessera/tessera/internal/clients"
	"github.com/tessera-agent-id/tessera/tessera/internal/consent"
	"github.com/tessera-agent-id/tessera/tessera/internal/dbtest"
	"github.com/tessera-agent-id/tessera/tessera/internal/keys"
	"github.com/tessera-agent-id/tessera/tessera/internal/revocation"
	"github.com/tessera-agent-id/tessera/tessera/internal/seed"
	"github.com/tessera-agent-id/tessera/tessera/internal/session"
	"github.com/tessera-agent-id/tessera/tessera/internal/token"
	"github.com/tessera-agent-id/tessera/tessera/internal/users"
)

const (
	testAdminToken   = "test-admin-token"
	testMailResource = "http://mail.test"
	// introspection credential used by the simulated Mail server in tests
	testIntrospectionToken = "test-introspection-token"
)

// newDBServer builds a fully wired Server backed by an isolated test schema.
func newDBServer(t *testing.T) *Server {
	t.Helper()
	pool := dbtest.New(t)
	k, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	set := keys.NewSet(k)
	iss, err := token.NewIssuer(testIssuer, set.Active)
	if err != nil {
		t.Fatal(err)
	}
	store := agents.NewStore(pool)
	userStore, clientStore := users.NewStore(pool), clients.NewStore(pool)
	if err := seed.Run(context.Background(), userStore, clientStore); err != nil {
		t.Fatal(err)
	}
	return New(Options{
		DB: pool, Keys: set, Issuer: testIssuer, Agents: store, Tokens: iss,
		ClientAuth: clientauth.New(clientauth.Config{
			Agents:    store,
			Replay:    clientauth.NewPGReplayStore(pool),
			Audiences: []string{testIssuer, testIssuer + "/token"},
		}),
		AdminToken: testAdminToken,
		Users:      userStore,
		Clients:    clientStore,
		Sessions:   session.NewStore(pool),
		Consents:   consent.NewStore(pool),
		Codes:      authcode.NewStore(pool),
		Resources:  []string{testMailResource},
		DevMode:    true,

		Revocations:        revocation.NewStore(pool),
		Audit:              audit.New(pool),
		IntrospectionToken: testIntrospectionToken,

		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

func do(t *testing.T, h http.Handler, method, path, bearer string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req := httptest.NewRequest(method, path, r)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func postToken(t *testing.T, h http.Handler, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// registerAgent registers an agent via the admin API and returns it with its private key.
func registerAgent(t *testing.T, h http.Handler, name string, ceiling ...string) (*agents.Agent, *ecdsa.PrivateKey) {
	t.Helper()
	return registerAgentFor(t, h, name, "usr_alice", ceiling...)
}

// registerAgentFor registers an agent with the given sponsor.
func registerAgentFor(t *testing.T, h http.Handler, name, sponsor string, ceiling ...string) (*agents.Agent, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rec := do(t, h, http.MethodPost, "/admin/agents", testAdminToken, map[string]any{
		"name": name, "sponsor": sponsor,
		"public_jwk":    jose.JSONWebKey{Key: &key.PublicKey},
		"scope_ceiling": ceiling,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", rec.Code, rec.Body)
	}
	var a agents.Agent
	if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	return &a, key
}

func loginForm(t *testing.T, key *ecdsa.PrivateKey, clientID string, extra url.Values) url.Values {
	t.Helper()
	assertion, err := clientassertion.New(key, clientID, testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	f := url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {clientassertion.Type},
		"client_assertion":      {assertion},
	}
	for k, v := range extra {
		f[k] = v
	}
	return f
}

func oauthErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var e oauthError
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	return e.Error
}

// --- Admin API -------------------------------------------------------------

func TestAdminAuth(t *testing.T) {
	s := newTestServer(fakeDB{}) // auth is checked before any store access
	s.adminToken = testAdminToken

	for _, tok := range []string{"", "wrong", testAdminToken + "x"} {
		rec := do(t, s, http.MethodGet, "/admin/agents", tok, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: got %d, want 401", tok, rec.Code)
		}
		if rec.Header().Get("WWW-Authenticate") == "" {
			t.Fatal("401 must include WWW-Authenticate")
		}
	}

	s.adminToken = ""
	if rec := do(t, s, http.MethodGet, "/admin/agents", "anything", nil); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("admin API with no configured token: got %d, want 503", rec.Code)
	}
}

func TestAdminAgentLifecycle(t *testing.T) {
	s := newDBServer(t)
	a, _ := registerAgent(t, s, "email-assistant", "mail:read", "mail:draft")

	if rec := do(t, s, http.MethodGet, "/admin/agents/"+a.ID, testAdminToken, nil); rec.Code != http.StatusOK {
		t.Fatalf("get: %d", rec.Code)
	}

	rec := do(t, s, http.MethodGet, "/admin/agents", testAdminToken, nil)
	var list struct{ Agents []agents.Agent }
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if rec.Code != http.StatusOK || len(list.Agents) != 1 {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), `"d":`) {
		t.Fatal("admin API leaks private key material")
	}

	rec = do(t, s, http.MethodPost, "/admin/agents/"+a.ID+"/disable", testAdminToken, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"disabled"`) {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body)
	}
	rec = do(t, s, http.MethodPost, "/admin/agents/"+a.ID+"/enable", testAdminToken, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"active"`) {
		t.Fatalf("enable: %d %s", rec.Code, rec.Body)
	}

	if rec := do(t, s, http.MethodDelete, "/admin/agents/"+a.ID, testAdminToken, nil); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := do(t, s, http.MethodGet, "/admin/agents/"+a.ID, testAdminToken, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("get after delete: %d", rec.Code)
	}
}

func TestAdminValidation(t *testing.T) {
	s := newDBServer(t)
	registerAgent(t, s, "taken", "mail:read")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub := jose.JSONWebKey{Key: &key.PublicKey}

	tests := []struct {
		name string
		body any
		want int
	}{
		{"unknown scope", map[string]any{"name": "a", "sponsor": "usr_alice", "public_jwk": pub, "scope_ceiling": []string{"root"}}, 400},
		{"private key submitted", map[string]any{"name": "b", "sponsor": "usr_alice", "public_jwk": jose.JSONWebKey{Key: key}, "scope_ceiling": []string{"mail:read"}}, 400},
		{"unknown field", map[string]any{"name": "c", "sponsor": "usr_alice", "public_jwk": pub, "scope_ceiling": []string{"mail:read"}, "status": "active"}, 400},
		{"duplicate name", map[string]any{"name": "taken", "sponsor": "usr_alice", "public_jwk": pub, "scope_ceiling": []string{"mail:read"}}, 409},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if rec := do(t, s, http.MethodPost, "/admin/agents", testAdminToken, tt.body); rec.Code != tt.want {
				t.Fatalf("got %d, want %d: %s", rec.Code, tt.want, rec.Body)
			}
		})
	}
}

// --- Token endpoint ----------------------------------------------------------

// Phase 1b "done when": a registered agent gets a token.
func TestClientCredentialsIssuesAgentToken(t *testing.T) {
	s := newDBServer(t)
	a, key := registerAgent(t, s, "email-assistant", "mail:read", "mail:draft")

	rec := postToken(t, s, loginForm(t, key, a.ID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("token: %d %s", rec.Code, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("token response must be Cache-Control: no-store")
	}
	var resp tokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.TokenType != "Bearer" || resp.ExpiresIn != 300 || resp.Scope != "mail:read mail:draft" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	// The token is a real Tessera token about the agent, audience = Tessera.
	v, _ := tokencheck.New(tokencheck.Config{Issuer: testIssuer, Audience: testIssuer, Keys: s.keys.PublicKeys()})
	c, err := v.Validate(context.Background(), resp.AccessToken, "mail:read")
	if err != nil {
		t.Fatalf("issued token fails tokencheck: %v", err)
	}
	if c.Subject != a.ID || c.ClientID != a.ID {
		t.Fatalf("sub/client_id = %q/%q, want %q", c.Subject, c.ClientID, a.ID)
	}
}

func TestClientCredentialsNarrowsScope(t *testing.T) {
	s := newDBServer(t)
	a, key := registerAgent(t, s, "agent", "mail:read", "mail:draft")
	rec := postToken(t, s, loginForm(t, key, a.ID, url.Values{"scope": {"mail:read"}}))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"scope":"mail:read"`) {
		t.Fatalf("narrowed scope: %d %s", rec.Code, rec.Body)
	}
}

func TestClientCredentialsRejections(t *testing.T) {
	s := newDBServer(t)
	a, key := registerAgent(t, s, "agent", "mail:read")
	disabled, dKey := registerAgent(t, s, "disabled-agent", "mail:read")
	do(t, s, http.MethodPost, "/admin/agents/"+disabled.ID+"/disable", testAdminToken, nil)
	strangerKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	replayed := loginForm(t, key, a.ID, nil)
	if rec := postToken(t, s, replayed); rec.Code != http.StatusOK {
		t.Fatalf("setup for replay: %d %s", rec.Code, rec.Body)
	}

	tests := []struct {
		name     string
		form     url.Values
		wantCode int
		wantErr  string
	}{
		// "Done when": unregistered or disabled agents get 401.
		{"unregistered agent", loginForm(t, strangerKey, "agt_unregistered", nil), 401, errInvalidClient},
		{"disabled agent", loginForm(t, dKey, disabled.ID, nil), 401, errInvalidClient},
		{"wrong key for registered agent", loginForm(t, strangerKey, a.ID, nil), 401, errInvalidClient},
		{"replayed assertion", replayed, 401, errInvalidClient},
		{"no assertion", url.Values{"grant_type": {"client_credentials"}}, 401, errInvalidClient},
		{"client_id mismatch", loginForm(t, key, a.ID, url.Values{"client_id": {"agt_other"}}), 401, errInvalidClient},
		{"scope above ceiling", loginForm(t, key, a.ID, url.Values{"scope": {"mail:read mail:send"}}), 400, errInvalidScope},
		{"resource is an MCP server", loginForm(t, key, a.ID, url.Values{"resource": {"http://mail.test"}}), 400, errInvalidTarget},
		{"unsupported grant", url.Values{"grant_type": {"password"}}, 400, errUnsupportedGrantType},
		{"missing grant", url.Values{}, 400, errInvalidRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := postToken(t, s, tt.form)
			if rec.Code != tt.wantCode || oauthErrorCode(t, rec) != tt.wantErr {
				t.Fatalf("got %d %s, want %d %s", rec.Code, rec.Body, tt.wantCode, tt.wantErr)
			}
			if strings.Contains(rec.Body.String(), "access_token") {
				t.Fatal("error response contains a token")
			}
		})
	}
}

func TestTokenEndpointRequestFormat(t *testing.T) {
	s := newDBServer(t)
	a, key := registerAgent(t, s, "agent", "mail:read")

	// JSON body instead of form.
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(`{"grant_type":"client_credentials"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 400 || oauthErrorCode(t, rec) != errInvalidRequest {
		t.Fatalf("json body: %d %s", rec.Code, rec.Body)
	}

	// Credentials in the query string are ignored (body only).
	form := loginForm(t, key, a.ID, nil)
	req = httptest.NewRequest(http.MethodPost, "/token?"+form.Encode(), strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("credentials in the URL query must not be accepted")
	}

	// Repeated parameter.
	dup := loginForm(t, key, a.ID, nil)
	dup["scope"] = []string{"mail:read", "mail:read"}
	if rec := postToken(t, s, dup); rec.Code != 400 {
		t.Fatalf("repeated param: %d", rec.Code)
	}
}
