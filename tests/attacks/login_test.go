//go:build attacks

package attacks

// Attack suite, Phase 1c: user login (authorization code + PKCE) and consent.
// Needs the dev seed (TESSERA_DEV_SEED=true, as in docker-compose.yml).

import (
	"context"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tessera-agent-id/tessera/pkg/oauthclient"
)

const (
	loginClient   = "devlogin"
	loginRedirect = "http://127.0.0.1:9999/callback"
)

type webPage struct {
	status   int
	location string
	body     string
}

// newBrowserClient keeps cookies and never follows redirects, so the
// redirect back to the client app can be captured instead of followed.
func newBrowserClient() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func fetch(t *testing.T, c *http.Client, method, path string, form url.Values) webPage {
	t.Helper()
	target := path
	if strings.HasPrefix(path, "/") {
		target = baseURL() + path
	}
	var resp *http.Response
	var err error
	if method == http.MethodPost {
		resp, err = c.PostForm(target, form)
	} else {
		resp, err = c.Get(target)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return webPage{resp.StatusCode, resp.Header.Get("Location"), string(b)}
}

var hiddenField = regexp.MustCompile(`name="(csrf|request)" value="([^"]*)"`)

func hiddenFields(p webPage) url.Values {
	v := url.Values{}
	for _, m := range hiddenField.FindAllStringSubmatch(p.body, -1) {
		v.Set(m[1], html.UnescapeString(m[2]))
	}
	return v
}

type userLogin struct {
	pkce     oauthclient.PKCE
	state    string
	scope    string
	username string // default "alice"
	password string // default the dev seed password
}

func newLogin(t *testing.T) *userLogin {
	t.Helper()
	p, _ := oauthclient.NewPKCE()
	s, _ := oauthclient.NewState()
	return &userLogin{pkce: p, state: s, scope: "mail:read"}
}

func (l *userLogin) authorizeURL(mut func(url.Values)) string {
	u, _ := url.Parse(oauthclient.AuthRequest{
		AuthorizationEndpoint: baseURL() + "/authorize", ClientID: loginClient, RedirectURI: loginRedirect,
		Scope: l.scope, State: l.state, CodeChallenge: l.pkce.Challenge,
	}.URL())
	if mut != nil {
		q := u.Query()
		mut(q)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// getCode logs the user (alice by default) in, consents, and returns a fresh
// authorization code.
func (l *userLogin) getCode(t *testing.T) string {
	t.Helper()
	c := newBrowserClient()
	p := fetch(t, c, http.MethodGet, l.authorizeURL(nil), nil)
	form := hiddenFields(p)
	user, pass := "alice", "password"
	if l.username != "" {
		user, pass = l.username, l.password
	}
	form.Set("username", user)
	form.Set("password", pass)
	p = fetch(t, c, http.MethodPost, "/authorize/login", form)
	if p.status != http.StatusSeeOther {
		t.Fatalf("login failed (is TESSERA_DEV_SEED=true?): %d", p.status)
	}
	p = fetch(t, c, http.MethodGet, p.location, nil)
	if p.status == http.StatusOK { // consent screen (first time)
		form = hiddenFields(p)
		form.Set("decision", "allow")
		p = fetch(t, c, http.MethodPost, "/authorize/consent", form)
	}
	u, err := url.Parse(p.location)
	if err != nil || !strings.HasPrefix(p.location, loginRedirect) {
		t.Fatalf("expected redirect to client, got %d %q", p.status, p.location)
	}
	code, err := oauthclient.ParseCallback(u.Query(), l.state, baseURL())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func exchange(clientID, redirectURI, code, verifier string) error {
	_, err := oauthclient.ExchangeCode(context.Background(), nil, baseURL()+"/token", clientID, redirectURI, code, verifier, "")
	return err
}

func expectTokenError(t *testing.T, err error, status int, code string) {
	t.Helper()
	var te *oauthclient.TokenError
	if !errors.As(err, &te) || te.Status != status || te.Code != code {
		t.Fatalf("ATTACK SUCCEEDED or wrong rejection: got %v, want %d %s", err, status, code)
	}
}

func TestBaseline_UserLoginGetsToken(t *testing.T) {
	l := newLogin(t)
	if err := exchange(loginClient, loginRedirect, l.getCode(t), l.pkce.Verifier); err != nil {
		t.Fatal(err)
	}
}

func TestAttack_ReusedAuthCode(t *testing.T) {
	l := newLogin(t)
	code := l.getCode(t)
	if err := exchange(loginClient, loginRedirect, code, l.pkce.Verifier); err != nil {
		t.Fatal(err)
	}
	expectTokenError(t, exchange(loginClient, loginRedirect, code, l.pkce.Verifier), 400, "invalid_grant")
}

// An attacker who intercepts the code but not the verifier gets nothing.
func TestAttack_StolenCodeWrongPKCEVerifier(t *testing.T) {
	l := newLogin(t)
	attacker, _ := oauthclient.NewPKCE()
	expectTokenError(t, exchange(loginClient, loginRedirect, l.getCode(t), attacker.Verifier), 400, "invalid_grant")
}

func TestAttack_MismatchedRedirectURIAtTokenEndpoint(t *testing.T) {
	l := newLogin(t)
	expectTokenError(t, exchange(loginClient, "http://127.0.0.1:9999/evil", l.getCode(t), l.pkce.Verifier), 400, "invalid_grant")
}

func TestAttack_CodeRedeemedByAnotherClient(t *testing.T) {
	l := newLogin(t)
	expectTokenError(t, exchange("agent-app", loginRedirect, l.getCode(t), l.pkce.Verifier), 400, "invalid_grant")
}

func TestAttack_UnknownClientAtTokenEndpoint(t *testing.T) {
	l := newLogin(t)
	expectTokenError(t, exchange("evil-client", loginRedirect, l.getCode(t), l.pkce.Verifier), 401, "invalid_client")
}

// The authorization server must never redirect to an unregistered URI:
// that would hand the code to the attacker.
func TestAttack_RedirectToAttackerSite(t *testing.T) {
	l := newLogin(t)
	for _, evil := range []string{"https://evil.example/cb", loginRedirect + ".evil.example", loginRedirect + "/../../steal"} {
		p := fetch(t, newBrowserClient(), http.MethodGet, l.authorizeURL(func(q url.Values) { q.Set("redirect_uri", evil) }), nil)
		if p.status != http.StatusBadRequest || p.location != "" {
			t.Fatalf("ATTACK SUCCEEDED: redirect_uri %q -> %d %q", evil, p.status, p.location)
		}
	}
}

func TestAttack_UnknownClientAtAuthorize(t *testing.T) {
	l := newLogin(t)
	p := fetch(t, newBrowserClient(), http.MethodGet, l.authorizeURL(func(q url.Values) { q.Set("client_id", "evil-client") }), nil)
	if p.status != http.StatusBadRequest || p.location != "" {
		t.Fatalf("ATTACK SUCCEEDED: unknown client -> %d %q", p.status, p.location)
	}
}

func authorizeError(t *testing.T, l *userLogin, mut func(url.Values)) string {
	t.Helper()
	p := fetch(t, newBrowserClient(), http.MethodGet, l.authorizeURL(mut), nil)
	u, err := url.Parse(p.location)
	if err != nil || !strings.HasPrefix(p.location, loginRedirect) {
		t.Fatalf("expected an error redirect to the client, got %d %q", p.status, p.location)
	}
	_, err = oauthclient.ParseCallback(u.Query(), l.state, baseURL())
	var ae *oauthclient.AuthorizationError
	if !errors.As(err, &ae) {
		t.Fatalf("expected an authorization error, got %v", err)
	}
	return ae.Code
}

func TestAttack_ImplicitFlow(t *testing.T) {
	if got := authorizeError(t, newLogin(t), func(q url.Values) { q.Set("response_type", "token") }); got != "unsupported_response_type" {
		t.Fatalf("ATTACK SUCCEEDED: implicit flow -> %s", got)
	}
}

func TestAttack_NoPKCE(t *testing.T) {
	got := authorizeError(t, newLogin(t), func(q url.Values) { q.Del("code_challenge"); q.Del("code_challenge_method") })
	if got != "invalid_request" {
		t.Fatalf("ATTACK SUCCEEDED: no PKCE -> %s", got)
	}
}

func TestAttack_PKCEPlain(t *testing.T) {
	if got := authorizeError(t, newLogin(t), func(q url.Values) { q.Set("code_challenge_method", "plain") }); got != "invalid_request" {
		t.Fatalf("ATTACK SUCCEEDED: plain PKCE -> %s", got)
	}
}

func TestAttack_TokenForUnknownResource(t *testing.T) {
	if got := authorizeError(t, newLogin(t), func(q url.Values) { q.Set("resource", "https://evil.example") }); got != "invalid_target" {
		t.Fatalf("ATTACK SUCCEEDED: unknown resource -> %s", got)
	}
}

func TestAttack_PasswordGrant(t *testing.T) {
	resp, err := http.PostForm(baseURL()+"/token", url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"password"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("ATTACK SUCCEEDED: password grant -> %d", resp.StatusCode)
	}
}

// Attack table: "Mismatched iss in the login response -> the client rejects it".
// A malicious server sends a valid-looking response; our client library refuses it.
func TestAttack_MismatchedIssInLoginResponse(t *testing.T) {
	l := newLogin(t)
	forged := url.Values{"code": {"stolen-or-forged"}, "state": {l.state}, "iss": {"https://evil-as.example"}}
	if _, err := oauthclient.ParseCallback(forged, l.state, baseURL()); !errors.Is(err, oauthclient.ErrIssuerMismatch) {
		t.Fatalf("ATTACK SUCCEEDED: client accepted a response from another issuer: %v", err)
	}
}

func TestAttack_LoginCSRF(t *testing.T) {
	l := newLogin(t)
	c := newBrowserClient()
	form := hiddenFields(fetch(t, c, http.MethodGet, l.authorizeURL(nil), nil))
	form.Del("csrf")
	form.Set("username", "alice")
	form.Set("password", "password")
	if p := fetch(t, c, http.MethodPost, "/authorize/login", form); p.status != http.StatusForbidden {
		t.Fatalf("ATTACK SUCCEEDED: login without CSRF token -> %d", p.status)
	}
}

func TestAttack_ConsentClickjacking(t *testing.T) {
	resp, err := http.Get(newLogin(t).authorizeURL(nil))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("ATTACK POSSIBLE: login/consent pages can be framed")
	}
}
