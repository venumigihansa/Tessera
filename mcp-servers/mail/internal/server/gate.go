package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"

	"github.com/tessera-agent-id/tessera/mcp-servers/mail/internal/policy"
	"github.com/tessera-agent-id/tessera/mcp-servers/mail/internal/store"
	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

// Keys in auth.TokenInfo.Extra. The TokenInfo is created per HTTP request by
// verify, and the MCP SDK hands that same TokenInfo to the tool handler.
const (
	claimsKey        = "tessera.claims"
	authorizedKey    = "tessera.authorized_tool"
	policyContextKey = "tessera.policy_context"
)

const maxBody = 1 << 20

// verify is the SDK's TokenVerifier: every request to /mcp goes through
// pkg/tokencheck. A failure becomes 401 with
// WWW-Authenticate: Bearer error="invalid_token", resource_metadata="...".
func (s *Server) verify(ctx context.Context, raw string, _ *http.Request) (*auth.TokenInfo, error) {
	c, err := s.validator.Validate(ctx, raw)
	switch {
	case errors.Is(err, tokencheck.ErrUnavailable):
		// Can't tell whether the token was revoked: refuse it (fail closed).
		s.log.Error("token check unavailable", "err", err)
		return nil, errors.New("authorization server unavailable")
	case err != nil:
		s.log.Info("token rejected", "reason", err.Error()) // never log the token itself
		return nil, auth.ErrInvalidToken
	}
	return &auth.TokenInfo{
		Scopes:     c.Scopes(),
		Expiration: c.Expiry.Time(),
		// The SDK binds an MCP session to UserID, so a session started by one
		// agent-for-user pair can't be continued with another's token.
		UserID: c.Subject + " via " + c.ClientID,
		Extra:  map[string]any{claimsKey: c},
	}, nil
}

// toolCall is the part of a JSON-RPC tools/call request the gate needs.
type toolCall struct {
	Method string `json:"method"`
	Params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	} `json:"params"`
}

// gate runs after the token is verified and before the MCP SDK. For a
// tools/call it checks the tool's scope (403 insufficient_scope, the step-up
// signal) and the policy (403), writes the decision log, and marks the
// request as authorized for exactly that tool.
func (s *Server) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ti := auth.TokenInfoFromContext(r.Context())
		c := claimsFrom(ti)
		if c == nil {
			s.log.Error("gate: request without verified claims")
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		// No token passthrough: nothing past this point (the MCP SDK, tool
		// handlers, anything they call) can see or forward the caller's token.
		r.Header.Del("Authorization")

		if r.Method != http.MethodPost {
			next.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			http.Error(w, "request body too large or unreadable", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if trimmed := bytes.TrimLeft(body, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '[' {
			// One message per request, so each tool call passes the gate on its own.
			writeJSON(w, http.StatusBadRequest, oauthError{"invalid_request", "JSON-RPC batches are not supported"})
			return
		}
		var call toolCall
		if json.Unmarshal(body, &call) != nil || call.Method != "tools/call" {
			next.ServeHTTP(w, r) // initialize, tools/list, notifications... (malformed JSON: the SDK answers)
			return
		}
		required, known := toolScopes[call.Params.Name]
		if !known {
			next.ServeHTTP(w, r) // the SDK answers "unknown tool"
			return
		}

		d := store.Decision{JTI: c.ID, Subject: c.Subject, ClientID: c.ClientID, Actors: c.Act.Chain(),
			Tool: call.Params.Name, Details: summarize(call.Params.Arguments)}

		if !slices.Contains(ti.Scopes, required) {
			d.Decision, d.Reason = "deny", "missing scope "+required
			_ = s.record(r.Context(), d)
			// RFC 6750 §3.1 + MCP step-up: tell the client which scope to ask for.
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(
				`Bearer error="insufficient_scope", scope=%q, resource_metadata=%q, error_description=%q`,
				required, s.metadataURL, call.Params.Name+" requires "+required))
			writeJSON(w, http.StatusForbidden, oauthError{"insufficient_scope", call.Params.Name + " requires " + required})
			return
		}

		args := call.Params.Arguments
		if args == nil {
			args = map[string]any{}
		}
		if call.Params.Name == "send_email" {
			// Input validation before policy: the policy sees exactly the
			// (lower-cased, plain) addresses the tool will use.
			to, err := policy.Recipients(args["to"])
			if err != nil {
				d.Decision, d.Reason = "deny", "invalid recipients: "+err.Error()
				_ = s.record(r.Context(), d)
				writeJSON(w, http.StatusBadRequest, oauthError{"invalid_request", err.Error()})
				return
			}
			args = maps.Clone(args)
			args["to"] = to
		}

		// Ask the policy. For send_email it also gets how many emails this
		// agent sent in the last hour; counting, deciding and logging happen
		// atomically per agent (see store.DecideCounted).
		var policyCtx map[string]any
		var policyErr error
		decide := func(pctx map[string]any) store.Decision {
			policyCtx = pctx
			pd, err := s.policy.Decide(r.Context(), policyInput(c, call.Params.Name, args, pctx))
			d.PolicyVersion, policyErr = pd.Version, err
			switch {
			case err != nil:
				d.Decision, d.Reason = "deny", "policy error"
			case !pd.Allow:
				d.Decision, d.Reason = "deny", "policy: "+pd.Reason
			default:
				d.Decision, d.Reason = "allow", pd.Reason
			}
			return d
		}
		var logErr error
		if call.Params.Name == "send_email" {
			logErr = s.store.DecideCounted(r.Context(), c.ClientID, "send_email", time.Hour, func(n int) store.Decision {
				return decide(map[string]any{"sends_last_hour": n})
			})
		} else {
			logErr = s.store.RecordDecision(r.Context(), decide(nil))
		}
		s.logDecision(d)
		if logErr != nil {
			s.log.Error("decision log write failed", "err", logErr)
		}

		switch {
		case policyErr != nil:
			s.log.Error("policy evaluation failed", "err", policyErr)
			writeJSON(w, http.StatusInternalServerError, oauthError{"server_error", "policy evaluation failed"})
		case d.Decision == "deny":
			writeJSON(w, http.StatusForbidden, oauthError{"policy_denied", strings.TrimPrefix(d.Reason, "policy: ")})
		case d.Decision != "allow" || logErr != nil:
			// No log entry, no action (like Tessera's "no audit, no token").
			writeJSON(w, http.StatusInternalServerError, oauthError{"server_error", "decision log unavailable"})
		default:
			ti.Extra[authorizedKey] = call.Params.Name
			ti.Extra[policyContextKey] = policyCtx
			next.ServeHTTP(w, r)
		}
	})
}

type oauthError struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

func claimsFrom(ti *auth.TokenInfo) *tokencheck.Claims {
	if ti == nil || ti.Extra == nil {
		return nil
	}
	c, _ := ti.Extra[claimsKey].(*tokencheck.Claims)
	return c
}

func policyInput(c *tokencheck.Claims, tool string, args, context map[string]any) policy.Input {
	return policy.Input{Subject: c.Subject, ClientID: c.ClientID, Actors: c.Act.Chain(), Scopes: c.Scopes(),
		Tool: tool, Args: args, Context: context}
}

// record writes a denial to the decision log and the process log. (Allowed
// calls are recorded in gate, which refuses an allow it couldn't log.)
func (s *Server) record(ctx context.Context, d store.Decision) error {
	s.logDecision(d)
	err := s.store.RecordDecision(ctx, d)
	if err != nil {
		s.log.Error("decision log write failed", "err", err)
	}
	return err
}

func (s *Server) logDecision(d store.Decision) {
	s.log.Info("tool decision", "decision", d.Decision, "tool", d.Tool, "jti", d.JTI, "sub", d.Subject,
		"client_id", d.ClientID, "act", strings.Join(d.Actors, "<-"), "reason", d.Reason, "policy_version", d.PolicyVersion)
}

// summarize keeps the decision log useful without copying email content into it.
func summarize(args map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"to", "id", "folder"} {
		if v, ok := args[k]; ok {
			out[k] = v
		}
	}
	if b, ok := args["body"].(string); ok {
		out["body_bytes"] = len(b)
	}
	return out
}
