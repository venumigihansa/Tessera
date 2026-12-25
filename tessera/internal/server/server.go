// Package server wires Tessera's HTTP routes.
package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/agents"
	"github.com/tessera-agent-id/tessera/tessera/internal/audit"
	"github.com/tessera-agent-id/tessera/tessera/internal/authcode"
	"github.com/tessera-agent-id/tessera/tessera/internal/clientauth"
	"github.com/tessera-agent-id/tessera/tessera/internal/clients"
	"github.com/tessera-agent-id/tessera/tessera/internal/consent"
	"github.com/tessera-agent-id/tessera/tessera/internal/keys"
	"github.com/tessera-agent-id/tessera/tessera/internal/revocation"
	"github.com/tessera-agent-id/tessera/tessera/internal/session"
	"github.com/tessera-agent-id/tessera/tessera/internal/token"
	"github.com/tessera-agent-id/tessera/tessera/internal/users"
)

// Pinger is satisfied by *pgxpool.Pool; abstracted so handlers can be tested without Postgres.
type Pinger interface {
	Ping(ctx context.Context) error
}

// Options are the Server's dependencies.
type Options struct {
	DB         Pinger
	Keys       *keys.Set
	Issuer     string // Tessera's public base URL
	Agents     *agents.Store
	Tokens     *token.Issuer
	ClientAuth *clientauth.Verifier
	AdminToken string // bearer token for /admin/*; empty disables the admin API

	// User login and consent (Phase 1c).
	Users     *users.Store
	Clients   *clients.Store
	Sessions  *session.Store
	Consents  *consent.Store
	Codes     *authcode.Store
	Resources []string // resource servers user tokens may be issued for (besides Tessera)
	DevMode   bool     // show the seeded users on the login page

	// Revocation and audit (Phase 1e).
	Revocations        *revocation.Store
	Audit              *audit.Log
	IntrospectionToken string // bearer credential resource servers use at /introspect; empty disables it

	Log *slog.Logger
}

type Server struct {
	db         Pinger
	keys       *keys.Set
	issuer     string
	metadata   Metadata
	agents     *agents.Store
	tokens     *token.Issuer
	clientAuth *clientauth.Verifier
	adminToken string

	users         *users.Store
	clients       *clients.Store
	sessions      *session.Store
	consents      *consent.Store
	codes         *authcode.Store
	resources     []string
	devMode       bool
	secureCookies bool

	revocations        *revocation.Store
	auditLog           *audit.Log
	introspectionToken string
	selfTokens         *tokencheck.Validator // Tessera's own tokens with aud = Tessera (subject/actor tokens)
	ownTokens          *tokencheck.Validator // any Tessera token, any aud (introspection, revocation)

	log *slog.Logger
	mux *http.ServeMux
}

func New(o Options) *Server {
	s := &Server{
		db:         o.DB,
		keys:       o.Keys,
		issuer:     o.Issuer,
		metadata:   NewMetadata(o.Issuer),
		agents:     o.Agents,
		tokens:     o.Tokens,
		clientAuth: o.ClientAuth,
		adminToken: o.AdminToken,

		users:     o.Users,
		clients:   o.Clients,
		sessions:  o.Sessions,
		consents:  o.Consents,
		codes:     o.Codes,
		resources: o.Resources,
		devMode:   o.DevMode,

		revocations:        o.Revocations,
		auditLog:           o.Audit,
		introspectionToken: o.IntrospectionToken,

		log: o.Log,
		mux: http.NewServeMux(),
	}
	if u, err := url.Parse(o.Issuer); err == nil && u.Scheme == "https" {
		s.secureCookies = true
	}
	if o.Keys != nil {
		s.selfTokens, _ = tokencheck.New(tokencheck.Config{Issuer: o.Issuer, Audience: o.Issuer, Keys: o.Keys.PublicKeys()})
		s.ownTokens, _ = tokencheck.New(tokencheck.Config{Issuer: o.Issuer, SkipAudienceCheck: true, Keys: o.Keys.PublicKeys()})
	}
	s.routes()
	return s
}

func (s *Server) routes() {
	// Liveness: the process is up and serving. Does not touch dependencies.
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	// Readiness: dependencies (Postgres) are reachable.
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)

	// Discovery (RFC 8414) and Tessera's public signing keys (RFC 7517).
	s.mux.HandleFunc("GET /.well-known/oauth-authorization-server", s.handleMetadata)
	s.mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)

	// User login and consent: authorization code flow with PKCE.
	s.mux.HandleFunc("GET /authorize", s.handleAuthorize)
	s.mux.HandleFunc("POST /authorize/login", s.handleLogin)
	s.mux.HandleFunc("POST /authorize/consent", s.handleConsent)

	// Token endpoint (RFC 6749 §3.2): authorization_code, client_credentials, token-exchange.
	s.mux.HandleFunc("POST /token", s.handleToken)
	// Revocation (RFC 7009) and introspection (RFC 7662).
	s.mux.HandleFunc("POST /revoke", s.handleRevoke)
	s.mux.HandleFunc("POST /introspect", s.handleIntrospect)

	// Admin API: the agent registry.
	s.mux.HandleFunc("POST /admin/agents", s.requireAdmin(s.handleCreateAgent))
	s.mux.HandleFunc("GET /admin/agents", s.requireAdmin(s.handleListAgents))
	s.mux.HandleFunc("GET /admin/agents/{id}", s.requireAdmin(s.handleGetAgent))
	s.mux.HandleFunc("POST /admin/agents/{id}/disable", s.requireAdmin(s.handleSetAgentStatus(agents.StatusDisabled)))
	s.mux.HandleFunc("POST /admin/agents/{id}/enable", s.requireAdmin(s.handleSetAgentStatus(agents.StatusActive)))
	s.mux.HandleFunc("POST /admin/agents/{id}/recertify", s.requireAdmin(s.handleRecertify))
	s.mux.HandleFunc("GET /admin/users", s.requireAdmin(s.handleListUsers))
	s.mux.HandleFunc("POST /admin/users", s.requireAdmin(s.handleCreateUser))
	s.mux.HandleFunc("POST /admin/users/{id}/offboard", s.requireAdmin(s.handleOffboard))
	s.mux.HandleFunc("DELETE /admin/agents/{id}", s.requireAdmin(s.handleDeleteAgent))
	s.mux.HandleFunc("POST /admin/agents/{id}/revoke", s.requireAdmin(s.handleRevokeAgent))
	s.mux.HandleFunc("GET /admin/audit", s.requireAdmin(s.handleListAudit))
	s.mux.HandleFunc("GET /admin/audit/verify", s.requireAdmin(s.handleVerifyAudit))
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.db.Ping(ctx); err != nil {
		s.log.Warn("readiness check failed", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable", "database": "down"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "database": "up"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
