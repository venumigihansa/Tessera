package app

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/tessera-agent-id/tessera/pkg/oauthclient"
)

//go:embed static/index.html
var static embed.FS

const cookieName = "tessera_agent_session"

// Handler returns the app's HTTP routes.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		b, _ := static.ReadFile("static/index.html")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /login", a.handleLogin)
	mux.HandleFunc("GET /callback", a.handleCallback)
	mux.HandleFunc("GET /api/state", a.handleState)
	mux.HandleFunc("POST /api/chat", a.handleChat)
	mux.HandleFunc("POST /api/resume", a.handleResume)
	mux.HandleFunc("POST /api/logout", a.handleLogout)
	// Rejects cross-site POSTs (the session cookie must not let another site
	// chat as the user).
	return http.NewCrossOriginProtection().Handler(mux)
}

// sessionFor returns the browser's session, creating one if needed.
func (a *App) sessionFor(w http.ResponseWriter, r *http.Request) *session {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, err := r.Cookie(cookieName); err == nil {
		if s, ok := a.sessions[c.Value]; ok {
			return s
		}
	}
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	id := base64.RawURLEncoding.EncodeToString(b)
	s := &session{}
	a.sessions[id] = s
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return s
}

// handleLogin sends the browser to Tessera's authorize endpoint. With
// step_up=1 it asks for the scope set the paused tool call needs.
func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	s := a.sessionFor(w, r)
	s.mu.Lock()
	defer s.mu.Unlock()
	scope, prompt := a.cfg.InitialScope, ""
	if r.URL.Query().Get("step_up") == "1" && s.stepUp != nil {
		// Always show the consent screen for a step-up, even if the user
		// approved this scope before: they should see why it's asked now.
		scope, prompt = s.stepUp.Scope, "consent"
	}
	pkce, err := oauthclient.NewPKCE()
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	state, _ := oauthclient.NewState()
	s.state, s.verifier, s.loginScope = state, pkce.Verifier, scope
	d := a.cfg.Discovery
	s.note("authorize: scope %q, resource %s (PKCE S256)", scope, d.Issuer)
	http.Redirect(w, r, oauthclient.AuthRequest{
		AuthorizationEndpoint: d.AuthorizationEndpoint, ClientID: a.cfg.ClientID, RedirectURI: a.cfg.RedirectURI,
		Scope: scope, State: state, CodeChallenge: pkce.Challenge, Prompt: prompt,
		// The user's token is for Tessera itself: the agent exchanges it.
		Resource: d.Issuer,
	}.URL(), http.StatusFound)
}

// handleCallback finishes sign-in: checks iss and state, redeems the code.
func (a *App) handleCallback(w http.ResponseWriter, r *http.Request) {
	s := a.sessionFor(w, r)
	s.mu.Lock()
	defer s.mu.Unlock()
	d := a.cfg.Discovery
	state, verifier := s.state, s.verifier
	s.state, s.verifier = "", "" // one use
	code, err := oauthclient.ParseCallback(r.URL.Query(), state, d.Issuer)
	if err != nil {
		s.note("callback rejected: %v", err)
		if s.stepUp != nil {
			s.say("denied", "You didn't approve the extra permission, so I stopped.")
			s.pendingCalls, s.pendingResps, s.stepUp = nil, nil, nil
		} else {
			s.say("error", "Sign-in failed: "+err.Error())
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	tr, err := oauthclient.ExchangeCode(r.Context(), a.cfg.HTTP, d.TokenEndpoint, a.cfg.ClientID, a.cfg.RedirectURI, code, verifier, d.Issuer)
	if err != nil {
		s.say("error", "Sign-in failed: "+err.Error())
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	c := claims(tr.AccessToken)
	s.userToken, s.userScope = tr.AccessToken, strings.Fields(tr.Scope)
	s.userName, _ = c["sub"].(string)
	a.dropMail(s) // the next tool call exchanges the new token
	s.note("signed in: user %s, scope %q (iss and state checked)", s.userName, tr.Scope)
	dest := "/"
	if s.stepUp != nil {
		dest = "/?resume=1"
	}
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

type stateResponse struct {
	SignedIn  bool      `json:"signed_in"`
	User      string    `json:"user,omitempty"`
	Scope     []string  `json:"scope"`
	Agent     string    `json:"agent"`
	Model     string    `json:"model"`
	Messages  []Message `json:"messages"`
	Trace     []string  `json:"trace"`
	StepUp    *StepUp   `json:"step_up,omitempty"`
	Discovery []string  `json:"discovery"`
}

func (a *App) state(s *session) stateResponse {
	return stateResponse{
		SignedIn: s.userToken != "", User: s.userName, Scope: s.userScope,
		Agent: a.cfg.Agent.ID, Model: a.cfg.Model.Name(),
		Messages: append([]Message{}, s.messages...), Trace: append([]string{}, s.trace...),
		StepUp: s.stepUp, Discovery: a.cfg.Discovery.Steps,
	}
}

func (a *App) handleState(w http.ResponseWriter, r *http.Request) {
	s := a.sessionFor(w, r)
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, a.state(s))
}

func (a *App) handleChat(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Message string `json:"message"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&in); err != nil || strings.TrimSpace(in.Message) == "" {
		http.Error(w, `body must be {"message": "..."}`, http.StatusBadRequest)
		return
	}
	s := a.sessionFor(w, r)
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := contextWithTimeout(r, 2*time.Minute)
	defer cancel()
	a.Turn(ctx, s, strings.TrimSpace(in.Message))
	writeJSON(w, a.state(s))
}

func (a *App) handleResume(w http.ResponseWriter, r *http.Request) {
	s := a.sessionFor(w, r)
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := contextWithTimeout(r, 2*time.Minute)
	defer cancel()
	a.Resume(ctx, s)
	writeJSON(w, a.state(s))
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	s := a.sessionFor(w, r)
	s.mu.Lock()
	defer s.mu.Unlock()
	a.dropMail(s)
	s.state, s.verifier, s.loginScope = "", "", ""
	s.userToken, s.userScope, s.userName, s.mailClaim = "", nil, "", nil
	s.history, s.messages, s.trace = nil, nil, nil
	s.pendingCalls, s.pendingResps, s.stepUp, s.stepUps = nil, nil, nil, 0
	writeJSON(w, map[string]bool{"ok": true})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}

func contextWithTimeout(r *http.Request, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), d)
}
