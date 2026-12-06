//go:build attacks

package attacks

// Attack suite, Phases 1d and 1e: token exchange (delegation chains) and
// revocation. The "Mail server" here is a tokencheck.Validator configured the
// way the real Phase 2 Mail server will be: aud = Mail, act required,
// revocation checked through Tessera's introspection endpoint.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tessera-agent-id/tessera/pkg/oauthclient"
	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

const (
	mailResource  = "http://localhost:9001"
	tokenTypeAT   = "urn:ietf:params:oauth:token-type:access_token"
	exchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"
)

func introspectionToken() string {
	if v := os.Getenv("TESSERA_INTROSPECTION_TOKEN"); v != "" {
		return v
	}
	return "dev-introspection-token-change-me"
}

// userToken logs alice in (scope mail:read, no resource: aud = Tessera).
func userToken(t *testing.T) string {
	t.Helper()
	l := newLogin(t)
	tr, err := oauthclient.ExchangeCode(context.Background(), nil, baseURL()+"/token", loginClient, loginRedirect, l.getCode(t), l.pkce.Verifier, "")
	if err != nil {
		t.Fatal(err)
	}
	return tr.AccessToken
}

// agentToken registers an agent and logs it in, returning its own token.
func agentToken(t *testing.T, ceiling ...string) (agent, string) {
	t.Helper()
	a := register(t, ceiling...)
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {good(t, a)},
	}
	var tr oauthclient.TokenResponse
	if status, errCode := postJSON(t, "/token", form, &tr); status != http.StatusOK {
		t.Fatalf("agent login: %d %s", status, errCode)
	}
	return a, tr.AccessToken
}

func postJSON(t *testing.T, path string, form url.Values, out any) (int, string) {
	t.Helper()
	resp, err := http.PostForm(baseURL()+path, form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var raw json.RawMessage
	_ = json.NewDecoder(resp.Body).Decode(&raw)
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &e)
	if out != nil && resp.StatusCode == http.StatusOK {
		_ = json.Unmarshal(raw, out)
	}
	return resp.StatusCode, e.Error
}

type exchanged struct {
	status int
	err    string
	token  string
	scope  string
}

func tokenExchange(t *testing.T, subject, actor, resource, scope string) exchanged {
	t.Helper()
	form := url.Values{
		"grant_type": {exchangeGrant}, "resource": {resource},
		"subject_token": {subject}, "subject_token_type": {tokenTypeAT},
		"actor_token": {actor}, "actor_token_type": {tokenTypeAT},
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	var tr oauthclient.TokenResponse
	status, errCode := postJSON(t, "/token", form, &tr)
	if status != http.StatusOK && tr.AccessToken != "" {
		t.Fatal("error response leaked a token")
	}
	return exchanged{status, errCode, tr.AccessToken, tr.Scope}
}

func expectExchange(t *testing.T, got exchanged, status int, errCode string) {
	t.Helper()
	if got.status != status || got.err != errCode {
		t.Fatalf("ATTACK SUCCEEDED or wrong rejection: got %d %q, want %d %q", got.status, got.err, status, errCode)
	}
}

// mailServer validates tokens like the Phase 2 Mail server.
func mailServer(t *testing.T) *tokencheck.Validator {
	t.Helper()
	v, err := tokencheck.New(tokencheck.Config{
		Issuer: baseURL(), Audience: mailResource,
		Keys:         tokencheck.NewRemoteJWKS(baseURL() + "/.well-known/jwks.json"),
		RequireActor: true,
		Revocation:   &tokencheck.Introspection{URL: baseURL() + "/introspect", Token: introspectionToken()},
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestBaseline_DelegatedTokenWorksAtMail(t *testing.T) {
	a, at := agentToken(t, "mail:read", "mail:send")
	res := tokenExchange(t, userToken(t), at, mailResource, "")
	if res.status != http.StatusOK || res.scope != "mail:read" { // ceiling {read,send} ∩ user {read}
		t.Fatalf("exchange: %+v", res)
	}
	c, err := mailServer(t).Validate(context.Background(), res.token, "mail:read")
	if err != nil {
		t.Fatalf("Mail server rejects a legitimate delegated token: %v", err)
	}
	if c.Subject != "usr_alice" || c.Act == nil || c.Act.Sub != a.id {
		t.Fatalf("want sub=alice act=%s, got sub=%s act=%v", a.id, c.Subject, c.Act.Chain())
	}
}

func TestAttack_ExchangeForScopeAboveGrant(t *testing.T) {
	_, at := agentToken(t, "mail:read", "mail:send")
	expectExchange(t, tokenExchange(t, userToken(t), at, mailResource, "mail:send"), 400, "invalid_scope")
}

func TestAttack_SubAgentEscalates(t *testing.T) {
	_, parentTok := agentToken(t, "mail:read", "mail:send")
	_, childTok := agentToken(t, "mail:read", "mail:send", "mail:send:external")
	// The parent delegates mail:read to Tessera-audience, for re-delegation.
	parent := tokenExchange(t, userToken(t), parentTok, baseURL(), "mail:read")
	if parent.status != http.StatusOK {
		t.Fatalf("parent exchange: %+v", parent)
	}
	// The child's own ceiling is wider, but permissions only shrink down a chain.
	expectExchange(t, tokenExchange(t, parent.token, childTok, mailResource, "mail:send"), 400, "invalid_scope")
	expectExchange(t, tokenExchange(t, parent.token, childTok, mailResource, "mail:read mail:send:external"), 400, "invalid_scope")
	// The legitimate subset still works.
	if ok := tokenExchange(t, parent.token, childTok, mailResource, "mail:read"); ok.status != http.StatusOK {
		t.Fatalf("child exchange for the same scope: %+v", ok)
	}
}

func TestAttack_ChainDeeperThanThree(t *testing.T) {
	subject := userToken(t)
	for depth := 1; depth <= 3; depth++ {
		_, at := agentToken(t, "mail:read")
		res := tokenExchange(t, subject, at, baseURL(), "")
		if res.status != http.StatusOK {
			t.Fatalf("depth %d should be allowed: %+v", depth, res)
		}
		subject = res.token
	}
	_, at := agentToken(t, "mail:read")
	expectExchange(t, tokenExchange(t, subject, at, mailResource, ""), 400, "invalid_request")
}

func TestAttack_AgentLoopsBackIntoChain(t *testing.T) {
	_, aTok := agentToken(t, "mail:read")
	_, bTok := agentToken(t, "mail:read")
	ab := tokenExchange(t, userToken(t), aTok, baseURL(), "")
	ba := tokenExchange(t, ab.token, bTok, baseURL(), "")
	if ab.status != 200 || ba.status != 200 {
		t.Fatalf("setup: %+v %+v", ab, ba)
	}
	expectExchange(t, tokenExchange(t, ba.token, aTok, mailResource, ""), 400, "invalid_request")
}

func TestAttack_ImpersonationWithoutActor(t *testing.T) {
	_, at := agentToken(t, "mail:read")
	expectExchange(t, tokenExchange(t, userToken(t), "", mailResource, ""), 400, "invalid_request")
	// An agent's own token is not a user: it can't be the subject.
	expectExchange(t, tokenExchange(t, at, at, mailResource, ""), 400, "invalid_request")
	// A user token is not an agent: it can't be the actor.
	u := userToken(t)
	expectExchange(t, tokenExchange(t, u, u, mailResource, ""), 400, "invalid_request")
}

func TestAttack_ExchangeForUnknownResource(t *testing.T) {
	_, at := agentToken(t, "mail:read")
	expectExchange(t, tokenExchange(t, userToken(t), at, "http://evil.example", ""), 400, "invalid_target")
}

func TestAttack_UserTokenUsedDirectlyAtMail(t *testing.T) {
	mail := mailServer(t)
	// aud = Tessera: wrong audience.
	if _, err := mail.Validate(context.Background(), userToken(t)); !errors.Is(err, tokencheck.ErrInvalidToken) {
		t.Fatalf("ATTACK SUCCEEDED: user token (aud Tessera) accepted at Mail: %v", err)
	}
	// A user token minted for Mail has no act claim: no agent, no access.
	l := newLogin(t)
	code := func() string {
		c := newBrowserClient()
		p := fetch(t, c, http.MethodGet, l.authorizeURL(func(q url.Values) { q.Set("resource", mailResource) }), nil)
		form := hiddenFields(p)
		form.Set("username", "alice")
		form.Set("password", "password")
		p = fetch(t, c, http.MethodPost, "/authorize/login", form)
		p = fetch(t, c, http.MethodGet, p.location, nil)
		if p.status == http.StatusOK {
			form = hiddenFields(p)
			form.Set("decision", "allow")
			p = fetch(t, c, http.MethodPost, "/authorize/consent", form)
		}
		u, _ := url.Parse(p.location)
		code, err := oauthclient.ParseCallback(u.Query(), l.state, baseURL())
		if err != nil {
			t.Fatal(err)
		}
		return code
	}()
	tr, err := oauthclient.ExchangeCode(context.Background(), nil, baseURL()+"/token", loginClient, loginRedirect, code, l.pkce.Verifier, mailResource)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mail.Validate(context.Background(), tr.AccessToken); !errors.Is(err, tokencheck.ErrInvalidToken) {
		t.Fatalf("ATTACK SUCCEEDED: user token without act accepted at Mail: %v", err)
	}
}

// Phase 1e "done when": revoking an agent makes its tokens fail at the Mail
// server within ~2 seconds.
func TestAttack_RevokedAgentKeepsUsingTokens(t *testing.T) {
	a, at := agentToken(t, "mail:read")
	res := tokenExchange(t, userToken(t), at, mailResource, "")
	if res.status != http.StatusOK {
		t.Fatalf("exchange: %+v", res)
	}
	mail := mailServer(t)
	if _, err := mail.Validate(context.Background(), res.token); err != nil {
		t.Fatalf("before revoke: %v", err)
	}
	resp := admin(t, http.MethodPost, "/admin/agents/"+a.id+"/revoke", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke: %s", resp.Status)
	}
	start := time.Now()
	for {
		_, err := mail.Validate(context.Background(), res.token)
		if errors.Is(err, tokencheck.ErrInvalidToken) {
			t.Logf("revoked token rejected at Mail after %s", time.Since(start).Round(time.Millisecond))
			break
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("ATTACK SUCCEEDED: revoked agent's token still accepted after 2s (err=%v)", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// And it can't get new ones: its old agent token no longer exchanges...
	expectExchange(t, tokenExchange(t, userToken(t), at, mailResource, ""), 400, "invalid_request")
	// ...and it can't log in again.
	expect(t, login(t, good(t, a), nil), 401, "invalid_client")
}

func TestAttack_TokenUsedAfterClientRevokedIt(t *testing.T) {
	a, at := agentToken(t, "mail:read")
	res := tokenExchange(t, userToken(t), at, mailResource, "")
	if res.status != http.StatusOK {
		t.Fatalf("exchange: %+v", res)
	}
	form := url.Values{
		"token": {res.token}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion": {good(t, a)},
	}
	if status, e := postJSON(t, "/revoke", form, nil); status != http.StatusOK {
		t.Fatalf("revoke: %d %s", status, e)
	}
	if _, err := mailServer(t).Validate(context.Background(), res.token); !errors.Is(err, tokencheck.ErrInvalidToken) {
		t.Fatalf("ATTACK SUCCEEDED: token accepted after RFC 7009 revocation: %v", err)
	}
}

func TestAttack_RevokeSomeoneElsesToken(t *testing.T) {
	_, at := agentToken(t, "mail:read")
	other := register(t, "mail:read")
	res := tokenExchange(t, userToken(t), at, mailResource, "")
	form := url.Values{
		"token": {res.token}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion": {good(t, other)},
	}
	if status, e := postJSON(t, "/revoke", form, nil); status != 400 || e != "unauthorized_client" {
		t.Fatalf("ATTACK SUCCEEDED or wrong rejection: %d %q", status, e)
	}
}

func TestAttack_IntrospectionWithoutCredential(t *testing.T) {
	for _, auth := range []string{"", "Bearer wrong", "Basic " + introspectionToken()} {
		req, _ := http.NewRequest(http.MethodPost, baseURL()+"/introspect", strings.NewReader("token=x"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("ATTACK SUCCEEDED: introspection with %q: %s", auth, resp.Status)
		}
	}
}

func TestAudit_HashChainVerifies(t *testing.T) {
	resp := admin(t, http.MethodGet, "/admin/audit/verify", nil)
	defer resp.Body.Close()
	var v struct {
		OK      bool   `json:"ok"`
		Entries int    `json:"entries"`
		Problem string `json:"problem"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&v)
	if !v.OK || v.Entries == 0 {
		t.Fatalf("audit chain: %+v", v)
	}
	t.Logf("audit chain intact: %d entries", v.Entries)
}
