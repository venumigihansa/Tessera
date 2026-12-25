package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/tessera-agent-id/tessera/tessera/internal/agents"
	"github.com/tessera-agent-id/tessera/tessera/internal/audit"
	"github.com/tessera-agent-id/tessera/tessera/internal/users"
)

// requireAdmin guards the admin API with a static bearer token.
func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.adminToken == "" {
			writeOAuthError(w, http.StatusServiceUnavailable, "admin_disabled", "TESSERA_ADMIN_TOKEN is not set")
			return
		}
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		// Hash both sides so the comparison is constant-time regardless of length.
		gotSum, wantSum := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(s.adminToken))
		if !ok || subtle.ConstantTimeCompare(gotSum[:], wantSum[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="tessera-admin"`)
			writeOAuthError(w, http.StatusUnauthorized, "unauthorized", "admin token required")
			return
		}
		next(w, r)
	}
}

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	var in agents.NewAgent
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, "body must be JSON: "+err.Error())
		return
	}
	a, err := s.agents.Create(r.Context(), in)
	if err != nil {
		s.writeAgentError(w, err)
		return
	}
	s.log.Info("agent registered", "agent_id", a.ID, "name", a.Name, "sponsor", a.Sponsor, "scope_ceiling", a.ScopeCeiling, "expires_at", a.ExpiresAt)
	s.recordBestEffort(r.Context(), audit.Event{Event: audit.AgentCreated, Decision: "allow", Subject: a.ID,
		Details: map[string]any{"name": a.Name, "sponsor": a.Sponsor, "scope_ceiling": a.ScopeCeiling, "expires_at": a.ExpiresAt}})
	writeJSON(w, http.StatusCreated, a)
}

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	list, err := s.agents.List(r.Context())
	if err != nil {
		s.writeAgentError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": list})
}

func (s *Server) handleGetAgent(w http.ResponseWriter, r *http.Request) {
	a, err := s.agents.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeAgentError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) handleSetAgentStatus(st agents.Status) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, err := s.agents.SetStatus(r.Context(), r.PathValue("id"), st)
		if err != nil {
			s.writeAgentError(w, err)
			return
		}
		s.log.Info("agent status changed", "agent_id", a.ID, "status", a.Status)
		event := audit.AgentEnabled
		if st == agents.StatusDisabled {
			event = audit.AgentDisabled
		}
		s.recordBestEffort(r.Context(), audit.Event{Event: event, Decision: "allow", Subject: a.ID})
		writeJSON(w, http.StatusOK, a)
	}
}

func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.agents.Delete(r.Context(), id); err != nil {
		s.writeAgentError(w, err)
		return
	}
	s.log.Info("agent deleted", "agent_id", id)
	s.recordBestEffort(r.Context(), audit.Event{Event: audit.AgentDeleted, Decision: "allow", Subject: id})
	w.WriteHeader(http.StatusNoContent)
}

// handleRecertify extends an agent's expiry. Body: {"sponsor": "usr_...",
// "expires_at": "<RFC 3339>"} (expires_at optional: default 90 days). The
// sponsor named must be the agent's sponsor, so the audit log records who
// vouched for it.
func (s *Server) handleRecertify(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Sponsor   string     `json:"sponsor"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || in.Sponsor == "" {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, `body must be {"sponsor": "<user id>", "expires_at": "<RFC 3339, optional>"}`)
		return
	}
	until := time.Now().Add(agents.DefaultLifetime)
	if in.ExpiresAt != nil {
		until = *in.ExpiresAt
	}
	if u, err := s.users.Get(r.Context(), in.Sponsor); err != nil || !u.Active() {
		writeOAuthError(w, http.StatusForbidden, "forbidden", "sponsor is not a current user")
		return
	}
	a, err := s.agents.Recertify(r.Context(), r.PathValue("id"), in.Sponsor, until)
	if err != nil {
		s.writeAgentError(w, err)
		return
	}
	s.log.Info("agent recertified", "agent_id", a.ID, "sponsor", a.Sponsor, "expires_at", a.ExpiresAt)
	s.recordBestEffort(r.Context(), audit.Event{Event: audit.AgentRecertified, Decision: "allow", Subject: a.ID,
		ClientID: a.Sponsor, Reason: "recertified by sponsor " + a.Sponsor,
		Details: map[string]any{"sponsor": a.Sponsor, "expires_at": a.ExpiresAt}})
	writeJSON(w, http.StatusOK, a)
}

// handleOffboard: the user leaves. They can't log in or sponsor agents any
// more, every token about them is revoked, and every agent they sponsor is
// disabled with all its tokens revoked (the 1e kill switch, per agent).
func (s *Server) handleOffboard(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u, err := s.users.Offboard(r.Context(), id)
	if errors.Is(err, users.ErrNotFound) {
		writeOAuthError(w, http.StatusNotFound, "not_found", "user not found")
		return
	}
	if err != nil {
		s.serverError(w, "offboard user", err)
		return
	}
	revoked, err := s.agents.RevokeSponsoredBy(r.Context(), id)
	if err != nil {
		s.serverError(w, "revoke sponsored agents", err)
		return
	}
	s.log.Warn("user offboarded", "user_id", id, "agents_revoked", revoked)
	s.recordBestEffort(r.Context(), audit.Event{Event: audit.UserOffboarded, Decision: "allow", Subject: id,
		Reason:  "user offboarded: sessions ended, tokens and sponsored agents revoked",
		Details: map[string]any{"agents_revoked": revoked}})
	for _, a := range revoked {
		s.recordBestEffort(r.Context(), audit.Event{Event: audit.AgentRevoked, Decision: "allow", Subject: a,
			Reason: "sponsor " + id + " offboarded"})
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "agents_revoked": revoked})
}

// handleCreateUser adds a user (POST /admin/users). In a real deployment
// users come from the company's identity provider; this keeps the demo
// self-contained.
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username    string `json:"username"`
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Password    string `json:"password"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, `body must be {"username", "display_name", "email", "password"}`)
		return
	}
	u, err := s.users.Create(r.Context(), users.NewUser{Username: body.Username, DisplayName: body.DisplayName, Email: body.Email, Password: body.Password})
	switch {
	case errors.Is(err, users.ErrInvalid):
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, err.Error())
		return
	case errors.Is(err, users.ErrExists):
		writeOAuthError(w, http.StatusConflict, "conflict", err.Error())
		return
	case err != nil:
		s.serverError(w, "create user", err)
		return
	}
	s.recordBestEffort(r.Context(), audit.Event{Event: audit.UserCreated, Decision: "allow", Subject: u.ID, Reason: "user " + u.Username + " created"})
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	list, err := s.users.List(r.Context())
	if err != nil {
		s.serverError(w, "list users", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": list})
}

func (s *Server) writeAgentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, agents.ErrNotSponsor):
		writeOAuthError(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, agents.ErrInvalid):
		writeOAuthError(w, http.StatusBadRequest, errInvalidRequest, err.Error())
	case errors.Is(err, agents.ErrNotFound):
		writeOAuthError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, agents.ErrNameTaken):
		writeOAuthError(w, http.StatusConflict, "conflict", err.Error())
	default:
		s.log.Error("agent store error", "err", err)
		writeOAuthError(w, http.StatusInternalServerError, errServerError, "")
	}
}
