package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/audit"
	"github.com/tessera-agent-id/tessera/tessera/internal/clientauth"
	"github.com/tessera-agent-id/tessera/tessera/internal/clients"
	"github.com/tessera-agent-id/tessera/tessera/internal/token"
)

// handleRevoke is the RFC 7009 revocation endpoint. A client may revoke the
// tokens issued to it: agents authenticate with private_key_jwt, public
// clients identify themselves with client_id.
func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	form, ok := s.readForm(w, r)
	if !ok {
		return
	}
	ctx := r.Context()

	var clientID string
	if assertion := form.Get("client_assertion"); assertion != "" {
		agent, err := s.clientAuth.Verify(ctx, assertion)
		if errors.Is(err, clientauth.ErrInvalidClient) {
			writeOAuthError(w, http.StatusUnauthorized, errInvalidClient, "client authentication failed")
			return
		}
		if err != nil {
			s.serverError(w, "client authentication", err)
			return
		}
		clientID = agent.ID
	} else {
		clientID = form.Get("client_id")
		if _, err := s.clients.Get(ctx, clientID); errors.Is(err, clients.ErrNotFound) || clientID == "" {
			writeOAuthError(w, http.StatusUnauthorized, errInvalidClient, "client authentication failed")
			return
		} else if err != nil {
			s.serverError(w, "client lookup", err)
			return
		}
	}

	raw := form.Get("token")
	if raw == "" {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "token is required")
		return
	}
	c, err := s.ownTokens.Validate(ctx, raw)
	if err != nil {
		// RFC 7009 §2.2: an invalid or expired token is answered with 200;
		// there is nothing left to revoke.
		w.WriteHeader(http.StatusOK)
		return
	}
	if c.ClientID != clientID {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "the token was not issued to this client")
		return
	}
	if err := s.revocations.RevokeJTI(ctx, c.ID, c.Expiry.Time(), "revoked by client "+clientID); err != nil {
		s.serverError(w, "revoke token", err)
		return
	}
	s.recordBestEffort(ctx, audit.Event{Event: audit.TokenRevoked, Decision: "allow", JTI: c.ID, Subject: c.Subject,
		ClientID: c.ClientID, Actors: c.Act.Chain(), Reason: "revoked by client " + clientID})
	s.log.Info("token revoked", "jti", c.ID, "by", clientID)
	w.WriteHeader(http.StatusOK)
}

type introspection struct {
	Active    bool              `json:"active"`
	Scope     string            `json:"scope,omitempty"`
	ClientID  string            `json:"client_id,omitempty"`
	Sub       string            `json:"sub,omitempty"`
	Aud       []string          `json:"aud,omitempty"`
	Iss       string            `json:"iss,omitempty"`
	Exp       int64             `json:"exp,omitempty"`
	Iat       int64             `json:"iat,omitempty"`
	JTI       string            `json:"jti,omitempty"`
	TokenType string            `json:"token_type,omitempty"`
	Act       *tokencheck.Actor `json:"act,omitempty"`
}

// handleIntrospect is the RFC 7662 introspection endpoint, used by resource
// servers (the Mail server) to learn whether a token has been revoked.
func (s *Server) handleIntrospect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.introspectionToken == "" {
		writeOAuthError(w, http.StatusServiceUnavailable, "introspection_disabled", "TESSERA_INTROSPECTION_TOKEN is not set")
		return
	}
	if !bearerMatches(r, s.introspectionToken) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="tessera-introspection"`)
		writeOAuthError(w, http.StatusUnauthorized, "unauthorized", "resource server credential required")
		return
	}
	form, ok := s.readForm(w, r)
	if !ok {
		return
	}
	c, err := s.ownTokens.Validate(r.Context(), form.Get("token"))
	if err != nil {
		writeJSON(w, http.StatusOK, introspection{Active: false})
		return
	}
	revoked, reason, err := s.revocations.Revoked(r.Context(), c)
	if err != nil {
		s.serverError(w, "revocation check", err) // resource servers fail closed on 5xx
		return
	}
	if revoked {
		s.log.Info("introspection: token inactive", "jti", c.ID, "reason", reason)
		writeJSON(w, http.StatusOK, introspection{Active: false})
		return
	}
	writeJSON(w, http.StatusOK, introspection{
		Active: true, Scope: c.Scope, ClientID: c.ClientID, Sub: c.Subject, Aud: c.Audience,
		Iss: c.Issuer, Exp: c.Expiry.Time().Unix(), Iat: c.IssuedAt.Time().Unix(), JTI: c.ID,
		TokenType: "Bearer", Act: c.Act,
	})
}

// --- admin: kill switch and audit --------------------------------------------

func (s *Server) handleRevokeAgent(w http.ResponseWriter, r *http.Request) {
	a, err := s.agents.Revoke(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeAgentError(w, err)
		return
	}
	s.recordBestEffort(r.Context(), audit.Event{Event: audit.AgentRevoked, Decision: "allow", Subject: a.ID,
		Reason: "kill switch: agent disabled and all its tokens revoked"})
	s.log.Warn("agent revoked", "agent_id", a.ID, "tokens_revoked_at", a.TokensRevokedAt)
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	entries, err := s.auditLog.List(r.Context(), r.URL.Query().Get("jti"), limit)
	if err != nil {
		s.serverError(w, "list audit", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	res, err := s.auditLog.Verify(r.Context())
	if err != nil {
		s.serverError(w, "verify audit", err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- helpers --------------------------------------------------------------------

// issue mints a token and records it in the audit log. If the audit entry
// can't be written, no token is returned: no unaudited tokens.
func (s *Server) issue(ctx context.Context, event string, req token.Request, details map[string]any) (string, *tokencheck.Claims, error) {
	raw, c, err := s.tokens.Issue(req)
	if err != nil {
		return "", nil, err
	}
	if details == nil {
		details = map[string]any{}
	}
	details["aud"] = req.Audience
	details["exp"] = c.Expiry.Time().Unix()
	err = s.auditLog.Record(ctx, audit.Event{Event: event, Decision: "allow", JTI: c.ID, Subject: c.Subject,
		ClientID: c.ClientID, Actors: c.Act.Chain(), Reason: c.Scope, Details: details})
	if err != nil {
		return "", nil, err
	}
	s.log.Info("token issued", "event", event, "jti", c.ID, "sub", c.Subject, "client_id", c.ClientID,
		"act", strings.Join(c.Act.Chain(), "<-"), "aud", req.Audience, "scope", c.Scope)
	return raw, c, nil
}

// recordDenial logs a denied token request (best effort).
func (s *Server) recordDenial(ctx context.Context, e audit.Event) {
	e.Event, e.Decision = audit.TokenDenied, "deny"
	s.recordBestEffort(ctx, e)
}

func (s *Server) recordBestEffort(ctx context.Context, e audit.Event) {
	if s.auditLog == nil {
		return
	}
	if err := s.auditLog.Record(ctx, e); err != nil {
		s.log.Error("audit write failed", "event", e.Event, "err", err)
	}
}

func (s *Server) serverError(w http.ResponseWriter, what string, err error) {
	s.log.Error(what, "err", err)
	writeOAuthError(w, http.StatusInternalServerError, errServerError, "")
}

func bearerMatches(r *http.Request, want string) bool {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	a, b := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(want))
	return ok && subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
