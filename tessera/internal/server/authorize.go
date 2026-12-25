package server

import (
	"context"
	"crypto/subtle"
	"embed"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/tessera-agent-id/tessera/tessera/internal/authcode"
	"github.com/tessera-agent-id/tessera/tessera/internal/clients"
	"github.com/tessera-agent-id/tessera/tessera/internal/scope"
	"github.com/tessera-agent-id/tessera/tessera/internal/seed"
	"github.com/tessera-agent-id/tessera/tessera/internal/session"
	"github.com/tessera-agent-id/tessera/tessera/internal/users"
)

//go:embed templates/*.html
var templateFS embed.FS

var pages = template.Must(template.ParseFS(templateFS, "templates/*.html"))

const (
	sessionCookie = "tessera_session"
	csrfCookie    = "tessera_csrf"
)

// authRequest is a validated authorization request (RFC 6749 §4.1.1 + PKCE + RFC 8707).
type authRequest struct {
	client      *clients.Client
	RedirectURI string
	Scopes      []string
	State       string
	Challenge   string
	Resource    string
	Prompt      string
	raw         string // the canonical query string, carried through the login and consent forms
}

// authError is a failed authorization request. If redirect is false the
// client or redirect_uri can't be trusted, so we show an error page and must
// NOT redirect (RFC 6749 §4.1.2.1); otherwise the error goes to the client.
type authError struct {
	redirect bool
	status   int
	code     string
	desc     string
}

// parseAuthRequest validates an authorization request. On a redirectable
// error the returned request has client, RedirectURI and State set.
func (s *Server) parseAuthRequest(ctx context.Context, q url.Values) (*authRequest, *authError) {
	page := func(status int, desc string) *authError {
		return &authError{status: status, code: errInvalidRequest, desc: desc}
	}
	if len(q["client_id"]) > 1 || len(q["redirect_uri"]) > 1 {
		return nil, page(http.StatusBadRequest, "client_id and redirect_uri must appear once.")
	}
	clientID := q.Get("client_id")
	if clientID == "" {
		return nil, page(http.StatusBadRequest, "The request has no client_id.")
	}
	client, err := s.clients.Get(ctx, clientID)
	if errors.Is(err, clients.ErrNotFound) {
		return nil, page(http.StatusBadRequest, "Unknown application (client_id "+clientID+").")
	}
	if err != nil {
		s.log.Error("client lookup", "err", err)
		return nil, page(http.StatusInternalServerError, "Something went wrong. Please try again.")
	}
	redirectURI := q.Get("redirect_uri")
	if !client.HasRedirectURI(redirectURI) {
		return nil, page(http.StatusBadRequest, "The redirect_uri is not registered for this application.")
	}

	// From here on, errors can safely be sent back to the client.
	req := &authRequest{client: client, RedirectURI: redirectURI, State: q.Get("state")}
	fail := func(code, desc string) (*authRequest, *authError) {
		return req, &authError{redirect: true, code: code, desc: desc}
	}

	for k, v := range q {
		if len(v) > 1 && k != "resource" {
			return fail(errInvalidRequest, "parameter "+k+" repeated")
		}
	}
	// OAuth 2.1 / RFC 9700: authorization code flow only, no implicit flow.
	if rt := q.Get("response_type"); rt != "code" {
		return fail("unsupported_response_type", "only response_type=code is supported")
	}
	// PKCE is mandatory, and only S256 (never "plain").
	if q.Get("code_challenge_method") != "S256" {
		return fail(errInvalidRequest, "code_challenge_method must be S256")
	}
	req.Challenge = q.Get("code_challenge")
	if !authcode.ValidChallenge(req.Challenge) {
		return fail(errInvalidRequest, "a valid S256 code_challenge is required")
	}

	req.Scopes = scope.Parse(q.Get("scope"))
	if len(req.Scopes) == 0 {
		return fail(errInvalidScope, "scope is required")
	}
	if err := scope.Validate(req.Scopes); err != nil {
		return fail(errInvalidScope, err.Error())
	}
	if !scope.IsSubset(req.Scopes, client.AllowedScopes) {
		return fail(errInvalidScope, "scope not allowed for this client")
	}

	// RFC 8707: the resource becomes the token's aud. Default: Tessera itself
	// (a token the user's app can later exchange in Phase 1d).
	switch res := q["resource"]; {
	case len(res) > 1:
		return fail(errInvalidTarget, "only one resource is supported")
	case len(res) == 0 || res[0] == "":
		req.Resource = s.issuer
	case !slices.Contains(s.allowedResources(), res[0]):
		return fail(errInvalidTarget, "unknown resource")
	default:
		req.Resource = res[0]
	}

	req.Prompt = q.Get("prompt")
	req.raw = q.Encode()
	return req, nil
}

// allowedResources are the audiences Tessera will issue user tokens for.
func (s *Server) allowedResources() []string {
	return append([]string{s.issuer}, s.resources...)
}

// handleAuthorize: GET /authorize. Validates the request, then shows the
// login page, the consent page, or (if already consented) redirects with a code.
func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	req, aerr := s.parseAuthRequest(r.Context(), r.URL.Query())
	if aerr != nil {
		s.failAuthorize(w, r, req, aerr, http.StatusFound)
		return
	}
	s.continueAuthorize(w, r, req, http.StatusFound)
}

// continueAuthorize decides the next step for a valid request.
func (s *Server) continueAuthorize(w http.ResponseWriter, r *http.Request, req *authRequest, redirectStatus int) {
	user := s.currentUser(r)
	if user == nil {
		s.renderLogin(w, r, req, "", "", http.StatusOK)
		return
	}
	granted, err := s.consents.Get(r.Context(), user.ID, req.client.ID)
	if err != nil {
		s.serverErrorPage(w, err)
		return
	}
	if req.Prompt != "consent" && scope.IsSubset(req.Scopes, granted) {
		s.issueCode(w, r, req, user, redirectStatus)
		return
	}
	s.renderConsent(w, r, req, user, granted)
}

// handleLogin: POST /authorize/login.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	req, ok := s.parseForm(w, r)
	if !ok {
		return
	}
	username := r.PostFormValue("username")
	user, err := s.users.Authenticate(r.Context(), username, r.PostFormValue("password"))
	if errors.Is(err, users.ErrInvalidCredentials) {
		s.log.Info("login failed", "username", username, "client_id", req.client.ID)
		s.renderLogin(w, r, req, username, "Invalid username or password.", http.StatusUnauthorized)
		return
	}
	if err != nil {
		s.serverErrorPage(w, err)
		return
	}

	// A brand-new session ID on every login (no session fixation).
	token, expires, err := s.sessions.Create(r.Context(), user.ID)
	if err != nil {
		s.serverErrorPage(w, err)
		return
	}
	s.setCookie(w, sessionCookie, token, expires)
	s.log.Info("user logged in", "user_id", user.ID, "client_id", req.client.ID)
	// Back to /authorize with the original request (POST-redirect-GET).
	http.Redirect(w, r, "/authorize?"+req.raw, http.StatusSeeOther)
}

// handleConsent: POST /authorize/consent.
func (s *Server) handleConsent(w http.ResponseWriter, r *http.Request) {
	req, ok := s.parseForm(w, r)
	if !ok {
		return
	}
	user := s.currentUser(r)
	if user == nil {
		s.renderLogin(w, r, req, "", "Your session expired. Please sign in again.", http.StatusUnauthorized)
		return
	}
	if r.PostFormValue("decision") != "allow" {
		s.log.Info("consent denied", "user_id", user.ID, "client_id", req.client.ID, "scope", scope.Join(req.Scopes))
		s.redirectToClient(w, r, req, url.Values{"error": {"access_denied"}, "error_description": {"the user denied the request"}}, http.StatusSeeOther)
		return
	}
	total, err := s.consents.Grant(r.Context(), user.ID, req.client.ID, req.Scopes)
	if err != nil {
		s.serverErrorPage(w, err)
		return
	}
	s.log.Info("consent granted", "user_id", user.ID, "client_id", req.client.ID, "scope", scope.Join(req.Scopes), "total", scope.Join(total))
	s.issueCode(w, r, req, user, http.StatusSeeOther)
}

// parseForm checks CSRF and re-validates the authorization request carried
// in the form. It writes the error response itself when it returns false.
func (s *Server) parseForm(w http.ResponseWriter, r *http.Request) (*authRequest, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.errorPage(w, http.StatusBadRequest, "Bad request", "The form could not be read.")
		return nil, false
	}
	if !s.validCSRF(r) {
		s.errorPage(w, http.StatusForbidden, "Request blocked", "The form expired or did not come from Tessera. Please start again from the application.")
		return nil, false
	}
	q, err := url.ParseQuery(r.PostFormValue("request"))
	if err != nil {
		s.errorPage(w, http.StatusBadRequest, "Bad request", "The authorization request is malformed.")
		return nil, false
	}
	// The hidden field is user-controlled, so validate it again from scratch.
	req, aerr := s.parseAuthRequest(r.Context(), q)
	if aerr != nil {
		s.failAuthorize(w, r, req, aerr, http.StatusSeeOther)
		return nil, false
	}
	return req, true
}

// issueCode creates a single-use code and sends the user back to the client.
func (s *Server) issueCode(w http.ResponseWriter, r *http.Request, req *authRequest, user *users.User, status int) {
	code, err := s.codes.Create(r.Context(), authcode.Code{
		ClientID:      req.client.ID,
		UserID:        user.ID,
		RedirectURI:   req.RedirectURI,
		Scopes:        req.Scopes,
		Resource:      req.Resource,
		CodeChallenge: req.Challenge,
	})
	if err != nil {
		s.serverErrorPage(w, err)
		return
	}
	s.log.Info("authorization code issued", "user_id", user.ID, "client_id", req.client.ID, "scope", scope.Join(req.Scopes), "resource", req.Resource)
	s.redirectToClient(w, r, req, url.Values{"code": {code}}, status)
}

// redirectToClient sends the browser to the client's redirect_uri with
// params, state, and iss (RFC 9207, so the client can detect mix-up attacks).
func (s *Server) redirectToClient(w http.ResponseWriter, r *http.Request, req *authRequest, params url.Values, status int) {
	u, err := url.Parse(req.RedirectURI)
	if err != nil {
		s.serverErrorPage(w, err)
		return
	}
	q := u.Query()
	for k, v := range params {
		q[k] = v
	}
	if req.State != "" {
		q.Set("state", req.State)
	}
	q.Set("iss", s.issuer)
	u.RawQuery = q.Encode()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), status)
}

func (s *Server) failAuthorize(w http.ResponseWriter, r *http.Request, req *authRequest, aerr *authError, status int) {
	if !aerr.redirect {
		s.log.Info("authorization request rejected", "reason", aerr.desc)
		s.errorPage(w, aerr.status, "This request can't be completed", aerr.desc)
		return
	}
	s.log.Info("authorization request rejected", "client_id", req.client.ID, "error", aerr.code, "reason", aerr.desc)
	s.redirectToClient(w, r, req, url.Values{"error": {aerr.code}, "error_description": {aerr.desc}}, status)
}

// --- sessions, CSRF and cookies ----------------------------------------------

func (s *Server) currentUser(r *http.Request) *users.User {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	userID, err := s.sessions.Lookup(r.Context(), c.Value)
	if err != nil {
		return nil
	}
	u, err := s.users.Get(r.Context(), userID)
	if err != nil || !u.Active() {
		return nil
	}
	return u
}

// csrfToken returns the double-submit CSRF token, setting its cookie if needed.
// A forged cross-site form can't read the cookie, so it can't send a matching field.
func (s *Server) csrfToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(csrfCookie); err == nil && len(c.Value) == 43 {
		return c.Value
	}
	tok, err := session.RandomToken()
	if err != nil {
		return ""
	}
	s.setCookie(w, csrfCookie, tok, time.Now().Add(session.DefaultTTL))
	return tok
}

func (s *Server) validCSRF(r *http.Request) bool {
	c, err := r.Cookie(csrfCookie)
	field := r.PostFormValue("csrf")
	return err == nil && c.Value != "" && subtle.ConstantTimeCompare([]byte(c.Value), []byte(field)) == 1
}

func (s *Server) setCookie(w http.ResponseWriter, name, value string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Expires:  expires,
		HttpOnly: true,                 // not readable by JavaScript
		Secure:   s.secureCookies,      // HTTPS-only when the issuer is https
		SameSite: http.SameSiteLaxMode, // not sent on cross-site POSTs
	})
}

// --- page rendering -------------------------------------------------------------

type scopeView struct {
	Name, Description string
	New               bool
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, req *authRequest, username, msg string, status int) {
	s.render(w, status, "login.html", map[string]any{
		"Title": "Sign in", "ClientName": req.client.Name, "Request": req.raw,
		"CSRF": s.csrfToken(w, r), "Username": username, "Error": msg,
		"DevHint": s.devMode, "DevPassword": seed.DevPassword,
	})
}

func (s *Server) renderConsent(w http.ResponseWriter, r *http.Request, req *authRequest, user *users.User, granted []string) {
	views := make([]scopeView, 0, len(req.Scopes))
	for _, sc := range req.Scopes {
		views = append(views, scopeView{Name: sc, Description: scope.Describe(sc), New: !slices.Contains(granted, sc)})
	}
	s.render(w, http.StatusOK, "consent.html", map[string]any{
		"Title": "Allow access", "ClientName": req.client.Name, "UserName": user.DisplayName,
		"UserEmail": user.Email, "Scopes": views, "Resource": req.Resource,
		"Request": req.raw, "CSRF": s.csrfToken(w, r),
	})
}

func (s *Server) errorPage(w http.ResponseWriter, status int, title, msg string) {
	s.render(w, status, "error.html", map[string]any{"Title": title, "Message": msg})
}

func (s *Server) serverErrorPage(w http.ResponseWriter, err error) {
	s.log.Error("authorize", "err", err)
	s.errorPage(w, http.StatusInternalServerError, "Something went wrong", "Please try again.")
}

func (s *Server) render(w http.ResponseWriter, status int, name string, data map[string]any) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	// No scripts at all, and no framing: blocks clickjacking of the consent button.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		s.log.Error("render", "page", name, "err", err)
	}
}
