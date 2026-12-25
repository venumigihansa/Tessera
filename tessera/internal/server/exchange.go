package server

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/agents"
	"github.com/tessera-agent-id/tessera/tessera/internal/audit"
	"github.com/tessera-agent-id/tessera/tessera/internal/delegation"
	"github.com/tessera-agent-id/tessera/tessera/internal/revocation"
	"github.com/tessera-agent-id/tessera/tessera/internal/scope"
	"github.com/tessera-agent-id/tessera/tessera/internal/token"
	"github.com/tessera-agent-id/tessera/tessera/internal/users"
)

// TokenTypeAccessToken is the RFC 8693 §3 token type for access tokens.
const TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"

type exchangeResponse struct {
	tokenResponse
	IssuedTokenType string `json:"issued_token_type"`
}

// tokenExchange turns a user's token (subject_token) plus an agent's own
// token (actor_token) into a short-lived delegated token for one resource
// (RFC 8693). The result says "agent X acting for user U", via the act claim.
func (s *Server) tokenExchange(w http.ResponseWriter, r *http.Request, form url.Values) {
	ctx := r.Context()
	subjectRaw, actorRaw := form.Get("subject_token"), form.Get("actor_token")
	if subjectRaw == "" || form.Get("subject_token_type") != TokenTypeAccessToken {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "subject_token with subject_token_type "+TokenTypeAccessToken+" is required")
		return
	}
	// Delegation only: without an actor this would be impersonation.
	if actorRaw == "" || form.Get("actor_token_type") != TokenTypeAccessToken {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "actor_token with actor_token_type "+TokenTypeAccessToken+" is required")
		return
	}
	if form.Get("audience") != "" {
		writeOAuthError(w, http.StatusBadRequest, errInvalidTarget, "use resource, not audience")
		return
	}
	if rt := form.Get("requested_token_type"); rt != "" && rt != TokenTypeAccessToken {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "only access tokens can be issued")
		return
	}
	resources := form["resource"]
	if len(resources) != 1 || !containsString(s.allowedResources(), resources[0]) {
		writeOAuthError(w, http.StatusBadRequest, errInvalidTarget, "exactly one known resource is required")
		return
	}
	resource := resources[0]

	deny := func(status int, code, reason string, subj, act *tokencheck.Claims) {
		e := audit.Event{Event: audit.TokenDenied, Reason: reason, Details: map[string]any{"grant_type": GrantTypeTokenExchange, "resource": resource, "requested": form.Get("scope")}}
		if subj != nil {
			e.JTI, e.Subject, e.Actors = subj.ID, subj.Subject, subj.Act.Chain()
		}
		if act != nil {
			e.ClientID = act.Subject
		}
		s.recordDenial(ctx, e)
		writeOAuthError(w, status, code, reason)
	}

	// Both tokens must be valid Tessera tokens addressed to Tessera itself
	// (aud = issuer), and not revoked.
	subj, err := s.validateOwn(r, subjectRaw)
	if err != nil {
		deny(http.StatusBadRequest, errInvalidRequest, "subject_token: "+err.Error(), nil, nil)
		return
	}
	actor, err := s.validateOwn(r, actorRaw)
	if err != nil {
		deny(http.StatusBadRequest, errInvalidRequest, "actor_token: "+err.Error(), subj, nil)
		return
	}

	// The actor token must be an agent's own token: about the agent, no chain.
	if actor.Act != nil || actor.Subject != actor.ClientID || !strings.HasPrefix(actor.Subject, revocation.AgentPrefix) {
		deny(http.StatusBadRequest, errInvalidRequest, "actor_token must be an agent token", subj, nil)
		return
	}
	agent, err := s.agents.Get(ctx, actor.Subject)
	if errors.Is(err, agents.ErrNotFound) {
		deny(http.StatusBadRequest, errInvalidRequest, "actor agent is not active", subj, actor)
		return
	}
	if err != nil {
		s.serverError(w, "look up agent", err)
		return
	}
	if ok, why := agent.Usable(time.Now()); !ok {
		deny(http.StatusBadRequest, errInvalidRequest, "actor agent is not active: "+why, subj, actor)
		return
	}

	// The subject must be a user (a user's own token, or a delegated token
	// about a user, for sub-agents).
	if u, err := s.users.Get(ctx, subj.Subject); errors.Is(err, users.ErrNotFound) {
		deny(http.StatusBadRequest, errInvalidRequest, "subject_token must be about a user", subj, actor)
		return
	} else if err != nil {
		s.serverError(w, "look up user", err)
		return
	} else if !u.Active() {
		deny(http.StatusBadRequest, errInvalidRequest, "user was offboarded", subj, actor)
		return
	}

	// User consent: from the consents table for a user's own token. For a
	// delegated subject token, its scopes already passed that check upstream.
	consent := subj.Scopes()
	if subj.Act == nil {
		consent, err = s.consents.Get(ctx, subj.Subject, subj.ClientID)
		if err != nil {
			s.serverError(w, "look up consent", err)
			return
		}
	}

	decision, err := delegation.Decide(delegation.Input{
		AgentID:       agent.ID,
		AgentScopes:   scope.Intersect(agent.ScopeCeiling, actor.Scopes()),
		SubjectScopes: subj.Scopes(),
		SubjectAct:    subj.Act,
		Consent:       consent,
		Requested:     scope.Parse(form.Get("scope")),
	})
	if err != nil {
		code := errInvalidScope
		if errors.Is(err, delegation.ErrChainTooDeep) || errors.Is(err, delegation.ErrActorInChain) {
			code = errInvalidRequest
		}
		s.log.Info("token exchange denied", "agent_id", agent.ID, "sub", subj.Subject, "reason", err.Error())
		deny(http.StatusBadRequest, code, err.Error(), subj, actor)
		return
	}

	raw, claims, err := s.issue(ctx, audit.TokenExchanged, token.Request{
		Subject:  subj.Subject,
		Audience: resource,
		ClientID: agent.ID,
		Scopes:   decision.Scopes,
		Act:      decision.Act,
		NotAfter: subj.Expiry.Time(), // never outlive the token it was derived from
	}, map[string]any{"subject_jti": subj.ID, "actor_jti": actor.ID})
	if err != nil {
		s.serverError(w, "issue delegated token", err)
		return
	}
	writeJSON(w, http.StatusOK, exchangeResponse{
		tokenResponse: tokenResponse{
			AccessToken: raw,
			TokenType:   "Bearer",
			ExpiresIn:   int(claims.Expiry.Time().Sub(claims.IssuedAt.Time()).Seconds()),
			Scope:       claims.Scope,
		},
		IssuedTokenType: TokenTypeAccessToken,
	})
}

// validateOwn checks a token Tessera issued to itself (aud = issuer),
// including revocation.
func (s *Server) validateOwn(r *http.Request, raw string) (*tokencheck.Claims, error) {
	c, err := s.selfTokens.Validate(r.Context(), raw)
	if err != nil {
		return nil, err
	}
	revoked, reason, err := s.revocations.Revoked(r.Context(), c)
	if err != nil {
		return nil, err
	}
	if revoked {
		return nil, errors.New(reason)
	}
	return c, nil
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
