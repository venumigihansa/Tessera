package server

import (
	"errors"
	"mime"
	"net/http"
	"net/url"
	"time"

	"github.com/tessera-agent-id/tessera/pkg/clientassertion"
	"github.com/tessera-agent-id/tessera/tessera/internal/audit"
	"github.com/tessera-agent-id/tessera/tessera/internal/authcode"
	"github.com/tessera-agent-id/tessera/tessera/internal/clientauth"
	"github.com/tessera-agent-id/tessera/tessera/internal/clients"
	"github.com/tessera-agent-id/tessera/tessera/internal/scope"
	"github.com/tessera-agent-id/tessera/tessera/internal/token"
)

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
}

// handleToken is the OAuth token endpoint (RFC 6749 §3.2).
func (s *Server) handleToken(w http.ResponseWriter, r *http.Request) {
	// Token responses must never be cached (RFC 6749 §5.1).
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	form, ok := s.readForm(w, r)
	if !ok {
		return
	}
	switch gt := form.Get("grant_type"); gt {
	case "authorization_code":
		s.authorizationCode(w, r, form)
	case "client_credentials":
		s.clientCredentials(w, r, form)
	case GrantTypeTokenExchange:
		s.tokenExchange(w, r, form)
	case "":
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "grant_type is required")
	default:
		// No password grant, ever (RFC 9700).
		writeOAuthError(w, http.StatusBadRequest, errUnsupportedGrantType, "")
	}
}

// readForm parses an OAuth form POST: form-encoded body only (credentials
// never travel in the URL), size-limited, no repeated parameters except
// resource. It writes the error response itself when it returns false.
func (s *Server) readForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "Content-Type must be application/x-www-form-urlencoded")
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "malformed form body")
		return nil, false
	}
	for k, v := range r.PostForm {
		if len(v) > 1 && k != "resource" { // RFC 6749 §3.2
			writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "parameter "+k+" repeated")
			return nil, false
		}
	}
	return r.PostForm, true
}

// authorizationCode exchanges a code from /authorize for a user token
// (RFC 6749 §4.1.3 + PKCE RFC 7636 §4.5 + RFC 8707).
func (s *Server) authorizationCode(w http.ResponseWriter, r *http.Request, form url.Values) {
	// Public clients identify themselves with client_id; PKCE replaces a secret.
	clientID := form.Get("client_id")
	if clientID == "" {
		writeOAuthError(w, http.StatusUnauthorized, errInvalidClient, "client_id is required")
		return
	}
	client, err := s.clients.Get(r.Context(), clientID)
	if errors.Is(err, clients.ErrNotFound) {
		s.log.Info("token request from unknown client", "client_id", clientID)
		writeOAuthError(w, http.StatusUnauthorized, errInvalidClient, "unknown client")
		return
	}
	if err != nil {
		s.log.Error("client lookup", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, errServerError, "")
		return
	}
	rawCode, verifier := form.Get("code"), form.Get("code_verifier")
	if rawCode == "" || verifier == "" {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "code and code_verifier are required")
		return
	}
	if len(form["resource"]) > 1 {
		writeOAuthError(w, http.StatusBadRequest, errInvalidTarget, "only one resource is supported")
		return
	}

	// Redeem first: the code is burned even if a later check fails, so an
	// attacker gets exactly one guess at the PKCE verifier.
	code, err := s.codes.Redeem(r.Context(), rawCode)
	switch {
	case errors.Is(err, authcode.ErrReused):
		// RFC 9700 §4.2.4: reuse means the code leaked, so the token issued
		// the first time is revoked too.
		s.log.Warn("authorization code reuse detected", "client_id", clientID,
			"code_client_id", code.ClientID, "user_id", code.UserID, "first_token_jti", code.IssuedJTI)
		if code.IssuedJTI != "" {
			if err := s.revocations.RevokeJTI(r.Context(), code.IssuedJTI, time.Now().Add(token.DefaultTTL+time.Minute), "authorization code reused"); err != nil {
				s.log.Error("revoke token after code reuse", "err", err)
			}
			s.recordBestEffort(r.Context(), audit.Event{Event: audit.TokenRevoked, Decision: "allow", JTI: code.IssuedJTI,
				Subject: code.UserID, ClientID: code.ClientID, Reason: "authorization code reused"})
		}
		s.recordDenial(r.Context(), audit.Event{Subject: code.UserID, ClientID: clientID, Reason: "authorization code reused",
			Details: map[string]any{"grant_type": "authorization_code"}})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid")
		return
	case errors.Is(err, authcode.ErrInvalid):
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid")
		return
	case err != nil:
		s.log.Error("redeem code", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, errServerError, "")
		return
	}

	deny := func(reason string) {
		s.log.Info("authorization code rejected", "client_id", clientID, "user_id", code.UserID, "reason", reason)
		s.recordDenial(r.Context(), audit.Event{Subject: code.UserID, ClientID: clientID, Reason: reason,
			Details: map[string]any{"grant_type": "authorization_code"}})
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code is invalid")
	}
	if code.ClientID != client.ID {
		deny("code was issued to another client")
		return
	}
	if form.Get("redirect_uri") != code.RedirectURI { // exact match with the authorize request
		deny("redirect_uri mismatch")
		return
	}
	if !authcode.VerifyPKCE(verifier, code.CodeChallenge) {
		deny("PKCE verifier does not match")
		return
	}
	if res := form.Get("resource"); res != "" && res != code.Resource {
		writeOAuthError(w, http.StatusBadRequest, errInvalidTarget, "resource differs from the authorization request")
		return
	}

	raw, claims, err := s.issue(r.Context(), audit.TokenIssued, token.Request{
		Subject:  code.UserID,
		Audience: code.Resource,
		ClientID: client.ID,
		Scopes:   code.Scopes,
	}, map[string]any{"grant_type": "authorization_code"})
	if err != nil {
		s.serverError(w, "issue token", err)
		return
	}
	if err := s.codes.SetIssuedJTI(r.Context(), rawCode, claims.ID); err != nil {
		s.log.Error("record issued jti", "err", err)
	}
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken: raw,
		TokenType:   "Bearer",
		ExpiresIn:   int(claims.Expiry.Time().Sub(claims.IssuedAt.Time()).Seconds()),
		Scope:       claims.Scope,
	})
}

// clientCredentials lets a registered agent log in with private_key_jwt and
// receive a token about itself (RFC 6749 §4.4 + RFC 7523 §2.2).
func (s *Server) clientCredentials(w http.ResponseWriter, r *http.Request, form url.Values) {
	if form.Get("client_assertion_type") != clientassertion.Type || form.Get("client_assertion") == "" {
		writeOAuthError(w, http.StatusUnauthorized, errInvalidClient, "private_key_jwt client authentication required")
		return
	}

	agent, err := s.clientAuth.Verify(r.Context(), form.Get("client_assertion"))
	if errors.Is(err, clientauth.ErrInvalidClient) {
		// Log the real reason; tell the caller nothing more specific.
		s.log.Info("client authentication failed", "reason", err.Error())
		s.recordDenial(r.Context(), audit.Event{Reason: err.Error(), Details: map[string]any{"grant_type": "client_credentials"}})
		writeOAuthError(w, http.StatusUnauthorized, errInvalidClient, "client authentication failed")
		return
	}
	if err != nil {
		s.log.Error("client authentication error", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, errServerError, "")
		return
	}
	if id := form.Get("client_id"); id != "" && id != agent.ID {
		writeOAuthError(w, http.StatusUnauthorized, errInvalidClient, "client authentication failed")
		return
	}

	// An agent's own token is only for Tessera (it becomes the actor_token in
	// token exchange). Tokens for MCP servers require a user (Phases 1c/1d).
	for _, res := range form["resource"] {
		if res != s.issuer {
			writeOAuthError(w, http.StatusBadRequest, errInvalidTarget, "agents may only request tokens for "+s.issuer)
			return
		}
	}

	granted := agent.ScopeCeiling
	if requested := scope.Parse(form.Get("scope")); len(requested) > 0 {
		if !scope.IsSubset(requested, agent.ScopeCeiling) {
			s.log.Info("scope above ceiling denied", "agent_id", agent.ID, "requested", requested, "ceiling", agent.ScopeCeiling)
			s.recordDenial(r.Context(), audit.Event{Subject: agent.ID, ClientID: agent.ID, Reason: "requested scope exceeds the agent's ceiling",
				Details: map[string]any{"grant_type": "client_credentials", "requested": scope.Join(requested)}})
			writeOAuthError(w, http.StatusBadRequest, errInvalidScope, "requested scope exceeds the agent's ceiling")
			return
		}
		granted = requested
	}

	raw, claims, err := s.issue(r.Context(), audit.TokenIssued, token.Request{
		Subject:  agent.ID,
		Audience: s.issuer,
		ClientID: agent.ID,
		Scopes:   granted,
	}, map[string]any{"grant_type": "client_credentials"})
	if err != nil {
		s.serverError(w, "issue token", err)
		return
	}
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken: raw,
		TokenType:   "Bearer",
		ExpiresIn:   int(claims.Expiry.Time().Sub(claims.IssuedAt.Time()).Seconds()),
		Scope:       claims.Scope,
	})
}
