package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/tessera-agent-id/tessera/tessera/internal/agents"
	"github.com/tessera-agent-id/tessera/tessera/internal/audit"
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
	s.log.Info("agent registered", "agent_id", a.ID, "name", a.Name, "owner", a.Owner, "scope_ceiling", a.ScopeCeiling)
	s.recordBestEffort(r.Context(), audit.Event{Event: audit.AgentCreated, Decision: "allow", Subject: a.ID,
		Details: map[string]any{"name": a.Name, "owner": a.Owner, "scope_ceiling": a.ScopeCeiling}})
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

func (s *Server) writeAgentError(w http.ResponseWriter, err error) {
	switch {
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
