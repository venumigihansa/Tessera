package server

import (
	"context"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/tessera-agent-id/tessera/pkg/oauthclient"
	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

const (
	devClient   = "devlogin"
	devRedirect = "http://127.0.0.1:9999/callback"
)

// browser is a scripted web browser: it keeps cookies and never follows
// redirects on its own, so each step of the flow can be inspected.
type browser struct {
	t    *testing.T
	ts   *httptest.Server
	http *http.Client
}

func newBrowser(t *testing.T, s *Server) *browser {
	t.Helper()
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, ts: ts, http: &http.Client{
		Jar:           jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type page struct {
	status   int
	location string
	body     string
}

func (b *browser) get(path string) page {
	b.t.Helper()
	resp, err := b.http.Get(b.ts.URL + path)
	if err != nil {
		b.t.Fatal(err)
	}
	return readPage(b.t, resp)
}

func (b *browser) post(path string, form url.Values) page {
	b.t.Helper()
	resp, err := b.http.PostForm(b.ts.URL+path, form)
	if err != nil {
		b.t.Fatal(err)
	}
	return readPage(b.t, resp)
}

func readPage(t *testing.T, resp *http.Response) page {
	t.Helper()
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return page{status: resp.StatusCode, location: resp.Header.Get("Location"), body: string(body)}
}

var hiddenRE = regexp.MustCompile(`name="(csrf|request)" value="([^"]*)"`)

// hidden returns the hidden form fields (csrf, request) of an HTML page.
func (p page) hidden() url.Values {
	v := url.Values{}
	for _, m := range hiddenRE.FindAllStringSubmatch(p.body, -1) {
		v.Set(m[1], html.UnescapeString(m[2]))
	}
	return v
}

// flow is one authorization attempt, as a client app would start it.
type flow struct {
	pkce     oauthclient.PKCE
	state    string
	scope    string
	resource string
}

func newFlow(t *testing.T, scope, resource string) *flow {
	t.Helper()
	p, err := oauthclient.NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	st, _ := oauthclient.NewState()
	return &flow{pkce: p, state: st, scope: scope, resource: resource}
}

func (f *flow) authorizePath() string {
	u, _ := url.Parse(oauthclient.AuthRequest{
		AuthorizationEndpoint: "/authorize", ClientID: devClient, RedirectURI: devRedirect,
		Scope: f.scope, State: f.state, CodeChallenge: f.pkce.Challenge, Resource: f.resource,
	}.URL())
	return u.String()
}

// callback parses a redirect to the client app the way the client would.
func (f *flow) callback(t *testing.T, p page) (string, error) {
	t.Helper()
	if !strings.HasPrefix(p.location, devRedirect+"?") {
		t.Fatalf("expected redirect to the client, got %d %q", p.status, p.location)
	}
	u, _ := url.Parse(p.location)
	return oauthclient.ParseCallback(u.Query(), f.state, testIssuer)
}

// loginAndConsent drives the browser through login and consent and returns the code.
func loginAndConsent(t *testing.T, b *browser, f *flow, username string) string {
	t.Helper()
	p := b.get(f.authorizePath())
	if p.status != http.StatusOK || !strings.Contains(p.body, "Sign in to Tessera") {
		t.Fatalf("want login page, got %d %s", p.status, p.body)
	}
	form := p.hidden()
	form.Set("username", username)
	form.Set("password", "password")
	p = b.post("/authorize/login", form)
	if p.status != http.StatusSeeOther || !strings.HasPrefix(p.location, "/authorize?") {
		t.Fatalf("login: want 303 back to /authorize, got %d %q", p.status, p.location)
	}
	p = b.get(p.location)
	if p.status != http.StatusOK || !strings.Contains(p.body, "Allow Tessera dev login?") {
		t.Fatalf("want consent page, got %d %s", p.status, p.body)
	}
	form = p.hidden()
	form.Set("decision", "allow")
	code, err := f.callback(t, b.post("/authorize/consent", form))
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	return code
}

func (b *browser) exchange(clientID, redirectURI, code, verifier, resource string) (*oauthclient.TokenResponse, error) {
	return oauthclient.ExchangeCode(context.Background(), b.ts.Client(), b.ts.URL+"/token", clientID, redirectURI, code, verifier, resource)
}

func wantTokenError(t *testing.T, err error, status int, code string) {
	t.Helper()
	var te *oauthclient.TokenError
	if !errors.As(err, &te) || te.Status != status || te.Code != code {
		t.Fatalf("want %d %s, got %v", status, code, err)
	}
}

// Phase 1c "done when": browser login gives you a user token.
func TestBrowserLoginGivesUserToken(t *testing.T) {
	s := newDBServer(t)
	b := newBrowser(t, s)
	f := newFlow(t, "mail:read mail:draft", testMailResource)

	code := loginAndConsent(t, b, f, "alice")
	tr, err := b.exchange(devClient, devRedirect, code, f.pkce.Verifier, "")
	if err != nil {
		t.Fatal(err)
	}
	if tr.TokenType != "Bearer" || tr.Scope != "mail:read mail:draft" {
		t.Fatalf("unexpected token response: %+v", tr)
	}

	// The resource became aud: the token is for the Mail server and only it.
	v, _ := tokencheck.New(tokencheck.Config{Issuer: testIssuer, Audience: testMailResource, Keys: s.keys.PublicKeys()})
	c, err := v.Validate(context.Background(), tr.AccessToken, "mail:read")
	if err != nil {
		t.Fatalf("user token fails tokencheck: %v", err)
	}
	if c.Subject != "usr_alice" || c.ClientID != devClient {
		t.Fatalf("sub/client_id = %q/%q", c.Subject, c.ClientID)
	}
	tessera, _ := tokencheck.New(tokencheck.Config{Issuer: testIssuer, Audience: testIssuer, Keys: s.keys.PublicKeys()})
	if _, err := tessera.Validate(context.Background(), tr.AccessToken); !errors.Is(err, tokencheck.ErrInvalidToken) {
		t.Fatal("a Mail-audience token must not be accepted for another audience")
	}
}

func TestResourceDefaultsToTessera(t *testing.T) {
	s := newDBServer(t)
	b := newBrowser(t, s)
	f := newFlow(t, "mail:read", "")
	tr, err := b.exchange(devClient, devRedirect, loginAndConsent(t, b, f, "bob"), f.pkce.Verifier, "")
	if err != nil {
		t.Fatal(err)
	}
	v, _ := tokencheck.New(tokencheck.Config{Issuer: testIssuer, Audience: testIssuer, Keys: s.keys.PublicKeys()})
	if _, err := v.Validate(context.Background(), tr.AccessToken); err != nil {
		t.Fatalf("token without resource should have aud = Tessera: %v", err)
	}
}

func TestConsentIsRememberedAndStepUpAsksAgain(t *testing.T) {
	s := newDBServer(t)
	b := newBrowser(t, s)
	loginAndConsent(t, b, newFlow(t, "mail:read", testMailResource), "alice")

	// Same scopes again: already logged in and consented, so straight back with a code.
	f := newFlow(t, "mail:read", testMailResource)
	p := b.get(f.authorizePath())
	if _, err := f.callback(t, p); err != nil || p.status != http.StatusFound {
		t.Fatalf("remembered consent: %d %v", p.status, err)
	}

	// Step-up: asking for more shows the consent screen, with the new scope marked.
	f = newFlow(t, "mail:read mail:send", testMailResource)
	p = b.get(f.authorizePath())
	if p.status != http.StatusOK || !strings.Contains(p.body, `class="new">Send emails to @acme.com`) {
		t.Fatalf("step-up should show consent with mail:send marked new: %d %s", p.status, p.body)
	}
	if strings.Contains(p.body, `class="new">Read your emails`) {
		t.Fatal("already-granted scope should not be marked new")
	}

	// prompt=consent forces the screen even when everything was granted.
	f = newFlow(t, "mail:read", testMailResource)
	if p := b.get(f.authorizePath() + "&prompt=consent"); p.status != http.StatusOK || !strings.Contains(p.body, "Allow") {
		t.Fatalf("prompt=consent: %d", p.status)
	}
}

func TestDenyConsent(t *testing.T) {
	s := newDBServer(t)
	b := newBrowser(t, s)
	f := newFlow(t, "mail:read", testMailResource)
	p := b.get(f.authorizePath())
	form := p.hidden()
	form.Set("username", "alice")
	form.Set("password", "password")
	p = b.get(b.post("/authorize/login", form).location)
	form = p.hidden()
	form.Set("decision", "deny")
	_, err := f.callback(t, b.post("/authorize/consent", form))
	var ae *oauthclient.AuthorizationError
	if !errors.As(err, &ae) || ae.Code != "access_denied" {
		t.Fatalf("want access_denied, got %v", err)
	}
}

// Phase 1c "done when": a wrong PKCE verifier, a mismatched redirect URI,
// a reused code or an unknown client is rejected.
func TestTokenRequestRejections(t *testing.T) {
	s := newDBServer(t)
	b := newBrowser(t, s)
	login := func() (*flow, string) {
		f := newFlow(t, "mail:read", testMailResource)
		// After the first login + consent, later codes come straight back.
		if _, err := s.users.Get(context.Background(), "usr_alice"); err != nil {
			t.Fatal(err)
		}
		p := b.get(f.authorizePath())
		if p.status == http.StatusOK { // first time: login page
			return f, loginAndConsentFrom(t, b, f, p)
		}
		code, err := f.callback(t, p)
		if err != nil {
			t.Fatal(err)
		}
		return f, code
	}

	t.Run("reused code", func(t *testing.T) {
		f, code := login()
		if _, err := b.exchange(devClient, devRedirect, code, f.pkce.Verifier, ""); err != nil {
			t.Fatalf("first use: %v", err)
		}
		_, err := b.exchange(devClient, devRedirect, code, f.pkce.Verifier, "")
		wantTokenError(t, err, 400, "invalid_grant")
	})
	t.Run("wrong PKCE verifier", func(t *testing.T) {
		_, code := login()
		other, _ := oauthclient.NewPKCE()
		_, err := b.exchange(devClient, devRedirect, code, other.Verifier, "")
		wantTokenError(t, err, 400, "invalid_grant")
	})
	t.Run("wrong verifier burns the code", func(t *testing.T) {
		f, code := login()
		other, _ := oauthclient.NewPKCE()
		_, _ = b.exchange(devClient, devRedirect, code, other.Verifier, "")
		_, err := b.exchange(devClient, devRedirect, code, f.pkce.Verifier, "")
		wantTokenError(t, err, 400, "invalid_grant")
	})
	t.Run("mismatched redirect URI", func(t *testing.T) {
		f, code := login()
		_, err := b.exchange(devClient, "http://127.0.0.1:9999/other", code, f.pkce.Verifier, "")
		wantTokenError(t, err, 400, "invalid_grant")
	})
	t.Run("unknown client", func(t *testing.T) {
		f, code := login()
		_, err := b.exchange("no-such-client", devRedirect, code, f.pkce.Verifier, "")
		wantTokenError(t, err, 401, "invalid_client")
	})
	t.Run("code issued to another client", func(t *testing.T) {
		f, code := login()
		_, err := b.exchange("agent-app", devRedirect, code, f.pkce.Verifier, "")
		wantTokenError(t, err, 400, "invalid_grant")
	})
	t.Run("different resource at token endpoint", func(t *testing.T) {
		f, code := login()
		_, err := b.exchange(devClient, devRedirect, code, f.pkce.Verifier, "http://other.test")
		wantTokenError(t, err, 400, "invalid_target")
	})
	t.Run("made-up code", func(t *testing.T) {
		f, _ := login()
		_, err := b.exchange(devClient, devRedirect, "not-a-real-code", f.pkce.Verifier, "")
		wantTokenError(t, err, 400, "invalid_grant")
	})
	t.Run("password grant", func(t *testing.T) {
		rec := postToken(t, s, url.Values{"grant_type": {"password"}, "username": {"alice"}, "password": {"password"}})
		if rec.Code != 400 || oauthErrorCode(t, rec) != errUnsupportedGrantType {
			t.Fatalf("password grant: %d %s", rec.Code, rec.Body)
		}
	})
}

func loginAndConsentFrom(t *testing.T, b *browser, f *flow, p page) string {
	t.Helper()
	form := p.hidden()
	form.Set("username", "alice")
	form.Set("password", "password")
	p = b.get(b.post("/authorize/login", form).location)
	form = p.hidden()
	form.Set("decision", "allow")
	code, err := f.callback(t, b.post("/authorize/consent", form))
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestAuthorizeRequestRejections(t *testing.T) {
	s := newDBServer(t)
	b := newBrowser(t, s)
	f := newFlow(t, "mail:read", "")
	base, _ := url.Parse(f.authorizePath())

	with := func(mut func(q url.Values)) string {
		q := base.Query()
		mut(q)
		return "/authorize?" + q.Encode()
	}

	// Untrusted client or redirect_uri: error page, and NO redirect anywhere.
	for name, path := range map[string]string{
		"unknown client":            with(func(q url.Values) { q.Set("client_id", "evil-app") }),
		"missing client_id":         with(func(q url.Values) { q.Del("client_id") }),
		"unregistered redirect_uri": with(func(q url.Values) { q.Set("redirect_uri", "https://evil.example/cb") }),
		"redirect_uri prefix trick": with(func(q url.Values) { q.Set("redirect_uri", devRedirect+"/../../evil") }),
		"redirect_uri extra query":  with(func(q url.Values) { q.Set("redirect_uri", devRedirect+"?x=1") }),
		"missing redirect_uri":      with(func(q url.Values) { q.Del("redirect_uri") }),
		"duplicated redirect_uri":   with(func(q url.Values) { q.Add("redirect_uri", devRedirect) }),
	} {
		t.Run(name, func(t *testing.T) {
			p := b.get(path)
			if p.status != http.StatusBadRequest || p.location != "" {
				t.Fatalf("want 400 error page without redirect, got %d %q", p.status, p.location)
			}
			if !strings.Contains(p.body, "did not send you back") {
				t.Fatal("error page missing")
			}
		})
	}

	// Trusted client: the error goes back to the client, with state and iss.
	for name, tt := range map[string]struct {
		path string
		code string
	}{
		"implicit flow":        {with(func(q url.Values) { q.Set("response_type", "token") }), "unsupported_response_type"},
		"no PKCE":              {with(func(q url.Values) { q.Del("code_challenge"); q.Del("code_challenge_method") }), errInvalidRequest},
		"PKCE plain":           {with(func(q url.Values) { q.Set("code_challenge_method", "plain") }), errInvalidRequest},
		"malformed challenge":  {with(func(q url.Values) { q.Set("code_challenge", "short") }), errInvalidRequest},
		"no scope":             {with(func(q url.Values) { q.Del("scope") }), errInvalidScope},
		"unknown scope":        {with(func(q url.Values) { q.Set("scope", "mail:read admin") }), errInvalidScope},
		"unknown resource":     {with(func(q url.Values) { q.Set("resource", "http://evil.test") }), errInvalidTarget},
		"two resources":        {with(func(q url.Values) { q["resource"] = []string{testMailResource, testIssuer} }), errInvalidTarget},
		"repeated scope param": {with(func(q url.Values) { q.Add("scope", "mail:send") }), errInvalidRequest},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.callback(t, b.get(tt.path))
			var ae *oauthclient.AuthorizationError
			if !errors.As(err, &ae) || ae.Code != tt.code {
				t.Fatalf("want %s, got %v", tt.code, err)
			}
		})
	}
}

func TestLoginPageSecurity(t *testing.T) {
	s := newDBServer(t)
	b := newBrowser(t, s)
	f := newFlow(t, "mail:read", "")

	resp, err := b.http.Get(b.ts.URL + f.authorizePath())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q (consent pages must not be framed)", got)
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("CSP must forbid framing")
	}
	for _, c := range resp.Cookies() {
		if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
			t.Fatalf("cookie %s must be HttpOnly and SameSite=Lax", c.Name)
		}
	}

	p := b.get(f.authorizePath())
	form := p.hidden()

	t.Run("wrong password", func(t *testing.T) {
		bad := url.Values{"csrf": {form.Get("csrf")}, "request": {form.Get("request")}, "username": {"alice"}, "password": {"nope"}}
		p := b.post("/authorize/login", bad)
		if p.status != http.StatusUnauthorized || !strings.Contains(p.body, "Invalid username or password") {
			t.Fatalf("got %d", p.status)
		}
	})
	t.Run("unknown user gets the same message", func(t *testing.T) {
		bad := url.Values{"csrf": {form.Get("csrf")}, "request": {form.Get("request")}, "username": {"mallory"}, "password": {"x"}}
		if p := b.post("/authorize/login", bad); p.status != http.StatusUnauthorized || !strings.Contains(p.body, "Invalid username or password") {
			t.Fatalf("got %d", p.status)
		}
	})
	t.Run("missing CSRF token", func(t *testing.T) {
		bad := url.Values{"request": {form.Get("request")}, "username": {"alice"}, "password": {"password"}}
		if p := b.post("/authorize/login", bad); p.status != http.StatusForbidden {
			t.Fatalf("got %d", p.status)
		}
	})
	t.Run("consent without a session", func(t *testing.T) {
		fresh := newBrowser(t, s)
		p := fresh.get(f.authorizePath())
		form := p.hidden()
		form.Set("decision", "allow")
		if p := fresh.post("/authorize/consent", form); p.status != http.StatusUnauthorized || p.location != "" {
			t.Fatalf("consent without login must not issue a code: %d %q", p.status, p.location)
		}
	})
	t.Run("tampered request field is re-validated", func(t *testing.T) {
		q, _ := url.ParseQuery(form.Get("request"))
		q.Set("redirect_uri", "https://evil.example/cb")
		bad := url.Values{"csrf": {form.Get("csrf")}, "request": {q.Encode()}, "username": {"alice"}, "password": {"password"}}
		if p := b.post("/authorize/login", bad); p.status != http.StatusBadRequest || p.location != "" {
			t.Fatalf("got %d %q", p.status, p.location)
		}
	})
}
