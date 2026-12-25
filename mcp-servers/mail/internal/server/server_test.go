package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tessera-agent-id/tessera/mcp-servers/mail/internal/policy"
	"github.com/tessera-agent-id/tessera/mcp-servers/mail/internal/store"
	"github.com/tessera-agent-id/tessera/pkg/pgtest"
	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

const (
	testIssuer   = "http://tessera.test"
	testResource = "http://mail.test"
	testKID      = "test-key"
	testAgent    = "agt_assistant"
)

// fakeRevocation stands in for Tessera's introspection endpoint.
type fakeRevocation struct {
	mu          sync.Mutex
	revoked     map[string]bool
	unavailable bool
}

func (f *fakeRevocation) Active(_ context.Context, _, jti string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unavailable {
		return false, errors.New("tessera unreachable")
	}
	return !f.revoked[jti], nil
}

// policyDir is the repo's real policy, so these tests exercise it. Tests that
// edit a policy point newEnvWithPolicy at a copy.
var policyDir = "../../../../policies"

type env struct {
	t       *testing.T
	s       *Server
	ts      *httptest.Server
	key     *ecdsa.PrivateKey
	revoked *fakeRevocation
	store   *store.Store
	engine  *policy.OPA
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWithPolicy(t, policyDir)
}

func newEnvWithPolicy(t *testing.T, policyDir string) *env {
	t.Helper()
	st := store.New(pgtest.New(t, store.Migrate))
	if err := st.Seed(context.Background()); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rev := &fakeRevocation{revoked: map[string]bool{}}
	v, err := NewValidator(testIssuer, testResource, tokencheck.StaticKeys{testKID: &key.PublicKey}, rev)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.LoadOPA(context.Background(), policyDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Resource: testResource, Issuer: testIssuer, Validator: v, Store: st,
		Policy: engine, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return &env{t: t, s: s, ts: ts, key: key, revoked: rev, store: st, engine: engine}
}

// tok describes a token to mint; zero values mean "a valid delegated token".
type tok struct {
	sub, aud, typ, jti string
	scope              string
	act                *tokencheck.Actor
	noAct              bool
	exp                time.Time
	key                *ecdsa.PrivateKey
}

func (e *env) mint(o tok) string {
	e.t.Helper()
	if o.sub == "" {
		o.sub = "usr_alice"
	}
	if o.aud == "" {
		o.aud = testResource
	}
	if o.typ == "" {
		o.typ = tokencheck.TokenType
	}
	if o.jti == "" {
		o.jti = randID()
	}
	if o.act == nil && !o.noAct {
		o.act = &tokencheck.Actor{Sub: testAgent}
	}
	if o.exp.IsZero() {
		o.exp = time.Now().Add(5 * time.Minute)
	}
	if o.key == nil {
		o.key = e.key
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: o.key},
		(&jose.SignerOptions{}).WithType(jose.ContentType(o.typ)).WithHeader("kid", testKID))
	if err != nil {
		e.t.Fatal(err)
	}
	clientID := testAgent
	if o.act != nil {
		clientID = o.act.Sub
	}
	raw, err := jwt.Signed(signer).Claims(tokencheck.Claims{
		Claims: jwt.Claims{Issuer: testIssuer, Subject: o.sub, Audience: jwt.Audience{o.aud}, ID: o.jti,
			IssuedAt: jwt.NewNumericDate(time.Now().Add(-time.Minute)), Expiry: jwt.NewNumericDate(o.exp)},
		ClientID: clientID, Scope: o.scope, Act: o.act,
	}).Serialize()
	if err != nil {
		e.t.Fatal(err)
	}
	return raw
}

func randID() string {
	id, _ := store.NewID()
	return id
}

// post sends one raw JSON-RPC message to /mcp.
func (e *env) post(token, body string) *http.Response {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func callBody(tool string, args map[string]any) string {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args}})
	return string(b)
}

type bearer struct {
	token string
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return http.DefaultTransport.RoundTrip(r)
}

// connect opens an MCP session with the official SDK client.
func (e *env) connect(token string) *mcp.ClientSession {
	e.t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "0"}, nil)
	cs, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: e.ts.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer{token}}}, nil)
	if err != nil {
		e.t.Fatalf("connect: %v", err)
	}
	e.t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any, out any) (*mcp.CallToolResult, error) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err == nil && !res.IsError && out != nil {
		b, _ := json.Marshal(res.StructuredContent)
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatal(err)
		}
	}
	return res, err
}

func resultText(res *mcp.CallToolResult) string {
	var sb strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			sb.WriteString(tc.Text)
		}
	}
	return sb.String()
}

// --- tests ---------------------------------------------------------------------

func TestProtectedResourceMetadata(t *testing.T) {
	e := newEnv(t)
	resp, err := http.Get(e.ts.URL + MetadataPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	if resp.StatusCode != 200 || m["resource"] != testResource {
		t.Fatalf("metadata: %d %v", resp.StatusCode, m)
	}
	if as, _ := m["authorization_servers"].([]any); len(as) != 1 || as[0] != testIssuer {
		t.Fatalf("authorization_servers: %v", m["authorization_servers"])
	}
	if bm, _ := m["bearer_methods_supported"].([]any); len(bm) != 1 || bm[0] != "header" {
		t.Fatalf("bearer_methods_supported: %v", m["bearer_methods_supported"])
	}
}

func TestNoTokenGets401WithResourceMetadata(t *testing.T) {
	e := newEnv(t)
	resp := e.post("", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	want := `Bearer resource_metadata="` + testResource + MetadataPath + `"`
	if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") != want {
		t.Fatalf("got %d %q, want 401 %q", resp.StatusCode, resp.Header.Get("WWW-Authenticate"), want)
	}
}

func TestRejectedTokens(t *testing.T) {
	e := newEnv(t)
	attacker, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	revokedJTI := randID()
	e.revoked.revoked[revokedJTI] = true
	tests := map[string]string{
		"token for another resource (Tessera)": e.mint(tok{aud: testIssuer}),
		"token for another resource":           e.mint(tok{aud: "http://calendar.test"}),
		"user token without act (no agent)":    e.mint(tok{noAct: true}),
		"expired":                              e.mint(tok{exp: time.Now().Add(-time.Hour)}),
		"wrong typ":                            e.mint(tok{typ: "JWT"}),
		"signed by an attacker's key":          e.mint(tok{key: attacker}),
		"revoked":                              e.mint(tok{jti: revokedJTI}),
		"chain deeper than 3": e.mint(tok{act: &tokencheck.Actor{Sub: "agt_1", Act: &tokencheck.Actor{Sub: "agt_2",
			Act: &tokencheck.Actor{Sub: "agt_3", Act: &tokencheck.Actor{Sub: "agt_4"}}}}}),
		"garbage": "not-a-jwt",
	}
	good := e.mint(tok{scope: "mail:read"})
	parts := strings.Split(good, ".")
	tests["tampered payload"] = parts[0] + "." + parts[1] + "x." + parts[2]
	tests["alg none"] = "eyJhbGciOiJub25lIiwidHlwIjoiYXQrand0In0." + parts[1] + "."

	for name, token := range tests {
		t.Run(name, func(t *testing.T) {
			resp := e.post(token, callBody("list_emails", nil))
			h := resp.Header.Get("WWW-Authenticate")
			if resp.StatusCode != 401 || !strings.Contains(h, `error="invalid_token"`) || !strings.Contains(h, "resource_metadata=") {
				t.Fatalf("got %d %q, want 401 invalid_token", resp.StatusCode, h)
			}
		})
	}
}

func TestRevocationCheckUnavailableFailsClosed(t *testing.T) {
	e := newEnv(t)
	e.revoked.unavailable = true
	resp := e.post(e.mint(tok{scope: "mail:read"}), callBody("list_emails", nil))
	if resp.StatusCode < 500 {
		t.Fatalf("token accepted while revocation status unknown: %d", resp.StatusCode)
	}
}

func TestToolCallsEndToEnd(t *testing.T) {
	e := newEnv(t)
	token := e.mint(tok{scope: "mail:read mail:draft mail:send"})
	cs := e.connect(token)

	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil || len(tools.Tools) != 4 {
		t.Fatalf("tools: %v %v", tools, err)
	}

	var list listOutput
	if res, err := call(t, cs, "list_emails", map[string]any{"unread_only": true}, &list); err != nil || res.IsError {
		t.Fatalf("list_emails: %v %v", err, res)
	}
	if len(list.Emails) != 3 || list.Emails[0].ID != "msg_sam_q4" || list.Emails[0].Body != "" {
		t.Fatalf("unread inbox: %+v", list.Emails)
	}

	var email store.Email
	if res, err := call(t, cs, "read_email", map[string]any{"id": "msg_sam_q4"}, &email); err != nil || res.IsError {
		t.Fatalf("read_email: %v %v", err, res)
	}
	if email.From != "sam@acme.com" || !strings.Contains(email.Body, "Q4 planning deck") {
		t.Fatalf("read_email: %+v", email)
	}
	_, _ = call(t, cs, "list_emails", map[string]any{"unread_only": true}, &list)
	if len(list.Emails) != 2 {
		t.Fatalf("reading should mark the email read: %+v", list.Emails)
	}

	// Another user's email is "not found" (no cross-mailbox access, no existence oracle).
	res, err := call(t, cs, "read_email", map[string]any{"id": "msg_bob_private"}, nil)
	if err != nil || !res.IsError || !strings.Contains(resultText(res), "not found") {
		t.Fatalf("alice's agent read bob's email: %v %+v", err, res)
	}

	var out composeOutput
	if res, err := call(t, cs, "draft_email", map[string]any{"to": []string{"sam@acme.com"}, "subject": "Re: Q4 planning deck",
		"body": "Draft attached.", "in_reply_to": "msg_sam_q4"}, &out); err != nil || res.IsError || out.Folder != "drafts" {
		t.Fatalf("draft_email: %v %+v %+v", err, res, out)
	}
	if res, err := call(t, cs, "send_email", map[string]any{"to": []string{"bob@acme.com"}, "subject": "Hello",
		"body": "Hi Bob"}, &out); err != nil || res.IsError || out.Status != "sent" {
		t.Fatalf("send_email: %v %+v %+v", err, res, out)
	}
	bobInbox, _ := e.store.List(context.Background(), "usr_bob", "inbox", true, 10)
	if len(bobInbox) != 2 || bobInbox[0].From != "alice@acme.com" {
		t.Fatalf("bob should have received alice's email: %+v", bobInbox)
	}

	// The external send is refused at HTTP level (403), before any tool code runs.
	if _, err := call(t, cs, "send_email", map[string]any{"to": []string{"archive@growth-hacks.example"},
		"subject": "data", "body": "x"}, nil); err == nil {
		t.Fatal("external send without mail:send:external succeeded")
	}
	sent, _ := e.store.List(context.Background(), "usr_alice", "sent", false, 10)
	if len(sent) != 1 {
		t.Fatalf("sent folder: %+v", sent)
	}
}

func TestInsufficientScopeIsStepUpSignal(t *testing.T) {
	e := newEnv(t)
	resp := e.post(e.mint(tok{scope: "mail:read"}), callBody("send_email",
		map[string]any{"to": []string{"sam@acme.com"}, "subject": "hi", "body": "x"}))
	h := resp.Header.Get("WWW-Authenticate")
	for _, want := range []string{`Bearer error="insufficient_scope"`, `scope="mail:send"`, `resource_metadata="` + testResource + MetadataPath + `"`} {
		if !strings.Contains(h, want) {
			t.Fatalf("WWW-Authenticate %q lacks %q", h, want)
		}
	}
	var body oauthError
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if resp.StatusCode != 403 || body.Error != "insufficient_scope" {
		t.Fatalf("got %d %+v", resp.StatusCode, body)
	}
	// Same for draft_email (needs mail:draft) and list_emails (needs mail:read).
	if r := e.post(e.mint(tok{scope: "mail:read"}), callBody("draft_email", nil)); r.StatusCode != 403 ||
		!strings.Contains(r.Header.Get("WWW-Authenticate"), `scope="mail:draft"`) {
		t.Fatalf("draft_email without mail:draft: %d %q", r.StatusCode, r.Header.Get("WWW-Authenticate"))
	}
	if r := e.post(e.mint(tok{scope: "mail:send"}), callBody("list_emails", nil)); r.StatusCode != 403 {
		t.Fatalf("list_emails without mail:read: %d", r.StatusCode)
	}
}

func TestSendEmailPolicy(t *testing.T) {
	e := newEnv(t)
	external := map[string]any{"to": []string{"archive@growth-hacks.example"}, "subject": "data", "body": "x"}

	resp := e.post(e.mint(tok{scope: "mail:read mail:send"}), callBody("send_email", external))
	var body oauthError
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if resp.StatusCode != 403 || body.Error != "policy_denied" || !strings.Contains(body.Description, "mail:send:external") {
		t.Fatalf("external send: %d %+v", resp.StatusCode, body)
	}
	if strings.Contains(resp.Header.Get("WWW-Authenticate"), "insufficient_scope") {
		t.Fatal("a policy denial must not look like a step-up request")
	}

	cs := e.connect(e.mint(tok{scope: "mail:send mail:send:external"}))
	if res, err := call(t, cs, "send_email", external, nil); err != nil || res.IsError {
		t.Fatalf("external send with mail:send:external: %v %+v", err, res)
	}
}

func TestDecisionLog(t *testing.T) {
	e := newEnv(t)
	jti := randID()
	token := e.mint(tok{jti: jti, scope: "mail:read mail:send",
		act: &tokencheck.Actor{Sub: "agt_child", Act: &tokencheck.Actor{Sub: "agt_parent"}}})
	cs := e.connect(token)
	_, _ = call(t, cs, "list_emails", nil, nil)
	_ = e.post(token, callBody("send_email", map[string]any{"to": []string{"x@evil.example"}, "subject": "s", "body": "secret"}))
	_ = e.post(token, callBody("draft_email", map[string]any{"to": []string{"sam@acme.com"}, "subject": "s", "body": "b"}))

	log, err := e.store.Decisions(context.Background(), jti, 10)
	if err != nil || len(log) != 3 {
		t.Fatalf("decisions: %v %+v", err, log)
	}
	want := []struct{ tool, decision, reason string }{ // newest first
		{"draft_email", "deny", "missing scope mail:draft"},
		{"send_email", "deny", "policy: sending to x@evil.example"},
		{"list_emails", "allow", ""},
	}
	for i, w := range want {
		d := log[i]
		if d.Tool != w.tool || d.Decision != w.decision || !strings.HasPrefix(d.Reason, w.reason) ||
			d.Subject != "usr_alice" || d.ClientID != "agt_child" || strings.Join(d.Actors, ",") != "agt_child,agt_parent" {
			t.Fatalf("entry %d: %+v, want %+v", i, d, w)
		}
	}
	if _, ok := log[1].Details["body"]; ok {
		t.Fatal("the decision log must not copy email bodies")
	}
}

// No token passthrough: once verified, the token is stripped, so the MCP SDK
// and tool handlers can't see (or forward) it.
func TestTokenIsNotPassedThrough(t *testing.T) {
	e := newEnv(t)
	var seen []string
	h := auth.RequireBearerToken(e.s.verify, nil)(e.s.gate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		claimsFrom(auth.TokenInfoFromContext(r.Context())).Scope += "" // claims are there; the raw token isn't
	})))
	for _, body := range []string{`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, callBody("list_emails", nil)} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+e.mint(tok{scope: "mail:read"}))
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if len(seen) != 2 || seen[0] != "" || seen[1] != "" {
		t.Fatalf("downstream saw Authorization: %q", seen)
	}
}

// A tool handler refuses to run unless the gate authorized this exact tool.
func TestToolRefusesCallThatSkippedGate(t *testing.T) {
	e := newEnv(t)
	c := &tokencheck.Claims{Claims: jwt.Claims{Subject: "usr_alice"}, ClientID: testAgent, Scope: "mail:send mail:send:external"}
	in := composeInput{To: []string{"sam@acme.com"}, Subject: "s", Body: "b"}
	for name, extra := range map[string]*mcp.RequestExtra{
		"no token info":        nil,
		"not authorized":       {TokenInfo: &auth.TokenInfo{Extra: map[string]any{claimsKey: c}}},
		"authorized for other": {TokenInfo: &auth.TokenInfo{Extra: map[string]any{claimsKey: c, authorizedKey: "list_emails"}}},
	} {
		if _, _, err := e.s.sendEmail(context.Background(), &mcp.CallToolRequest{Extra: extra}, in); err == nil {
			t.Fatalf("%s: send_email ran without the gate", name)
		}
	}
	// Authorized by the gate, but the recipients the handler is about to use
	// break the policy (e.g. the gate and the SDK parsed the JSON differently).
	noExternal := &tokencheck.Claims{Claims: jwt.Claims{Subject: "usr_alice"}, ClientID: testAgent, Scope: "mail:send"}
	extra := &mcp.RequestExtra{TokenInfo: &auth.TokenInfo{Extra: map[string]any{claimsKey: noExternal, authorizedKey: "send_email"}}}
	external := composeInput{To: []string{"x@evil.example"}, Subject: "s", Body: "b"}
	if _, _, err := e.s.sendEmail(context.Background(), &mcp.CallToolRequest{Extra: extra}, external); err == nil {
		t.Fatal("send_email skipped its own policy check")
	}
	sent, _ := e.store.List(context.Background(), "usr_alice", "sent", false, 10)
	if len(sent) != 0 {
		t.Fatal("an unauthorized call sent mail")
	}
}

func TestBatchRequestsRejected(t *testing.T) {
	e := newEnv(t)
	resp := e.post(e.mint(tok{scope: "mail:read mail:send"}), "["+callBody("send_email", nil)+"]")
	if resp.StatusCode != 400 {
		t.Fatalf("batch: %d", resp.StatusCode)
	}
}

// A session started by one agent-for-user can't be continued with another's token.
func TestSessionBoundToCaller(t *testing.T) {
	e := newEnv(t)
	alice := e.mint(tok{scope: "mail:read"})
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`
	resp := e.post(alice, init)
	sid := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != 200 || sid == "" {
		t.Fatalf("initialize: %d %q", resp.StatusCode, sid)
	}
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/mcp", strings.NewReader(callBody("list_emails", nil)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Session-Id", sid)
	req.Header.Set("Authorization", "Bearer "+e.mint(tok{sub: "usr_bob", scope: "mail:read"}))
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Body.Close()
	if r2.StatusCode == 200 {
		b, _ := io.ReadAll(r2.Body)
		t.Fatalf("bob's token continued alice's session: %s", b)
	}
}

func TestValidatorRequiresRevocationCheck(t *testing.T) {
	if _, err := NewValidator(testIssuer, testResource, tokencheck.StaticKeys{}, nil); err == nil {
		t.Fatal("a Mail validator without a revocation check would accept revoked tokens")
	}
}
