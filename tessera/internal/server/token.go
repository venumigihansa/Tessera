package server

import (
	"errors"
	"mime"
	"net/http"
	"net/url"

	"github.com/tessera-agent-id/tessera/pkg/clientassertion"
	"github.com/tessera-agent-id/tessera/tessera/internal/clientauth"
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

	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "Content-Type must be application/x-www-form-urlencoded")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "malformed form body")
		return
	}
	form := r.PostForm // body only: credentials must never travel in the URL
	for k, v := range form {
		if len(v) > 1 && k != "resource" { // RFC 6749 §3.2: no repeated parameters
			writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "parameter "+k+" repeated")
			return
		}
	}

	switch gt := form.Get("grant_type"); gt {
	case "client_credentials":
		s.clientCredentials(w, r, form)
	case "":
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "grant_type is required")
	default:
		// authorization_code (1c) and token-exchange (1d) are added later.
		writeOAuthError(w, http.StatusBadRequest, errUnsupportedGrantType, "")
	}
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
			writeOAuthError(w, http.StatusBadRequest, errInvalidScope, "requested scope exceeds the agent's ceiling")
			return
		}
		granted = requested
	}

	raw, claims, err := s.tokens.Issue(token.Request{
		Subject:  agent.ID,
		Audience: s.issuer,
		ClientID: agent.ID,
		Scopes:   granted,
	})
	if err != nil {
		s.log.Error("issue token", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, errServerError, "")
		return
	}
	s.log.Info("token issued", "grant_type", "client_credentials", "jti", claims.ID, "sub", claims.Subject, "scope", claims.Scope)
	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken: raw,
		TokenType:   "Bearer",
		ExpiresIn:   int(claims.Expiry.Time().Sub(claims.IssuedAt.Time()).Seconds()),
		Scope:       claims.Scope,
	})
}
