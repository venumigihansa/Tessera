// Package tokencheck is the single shared access-token validator used by
// Tessera and every MCP server.
//
// It validates JWT access tokens per RFC 9068 (JWT Profile for OAuth 2.0
// Access Tokens) following the RFC 8725 (JWT Best Current Practices) rules:
//
//   - only ES256 is accepted; "none", HMAC and RSA algorithms are rejected
//   - the typ header must be "at+jwt" (explicit typing, RFC 8725 §3.11)
//   - the signature is verified against the issuer's key selected by kid
//   - iss must equal the expected issuer, aud must contain this resource
//   - exp is required and enforced; nbf and iat are checked when present
//   - sub, iat, jti and client_id must be present (RFC 9068 §2.2)
//   - a delegation chain (act claim, RFC 8693 §4.1) is well-formed and at
//     most MaxChainDepth deep; RequireActor rejects tokens with no act
//   - optionally, the token has not been revoked (Config.Revocation)
//   - every required scope must be granted
//
// Errors wrap ErrInvalidToken (respond 401), ErrInsufficientScope (respond
// 403 with error="insufficient_scope", RFC 6750 §3.1) or ErrUnavailable
// (revocation status unknown: respond 503).
package tokencheck

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// TokenType is the JOSE typ header value for JWT access tokens (RFC 9068 §2.1).
const TokenType = "at+jwt"

// Algorithm is the only signature algorithm Tessera issues or accepts.
const Algorithm = jose.ES256

// maxTokenSize bounds the work done on attacker-supplied input.
const maxTokenSize = 8 << 10

// MaxChainDepth is the most agents a delegation chain may contain.
const MaxChainDepth = 3

var (
	// ErrInvalidToken means the token must not be trusted at all (HTTP 401).
	ErrInvalidToken = errors.New("invalid token")
	// ErrInsufficientScope means the token is valid but lacks a required scope (HTTP 403).
	ErrInsufficientScope = errors.New("insufficient scope")
	// ErrUnavailable means revocation status could not be checked (HTTP 503).
	// The token is not accepted: revocation checks fail closed.
	ErrUnavailable = errors.New("token status unavailable")
)

// Actor is one link of a delegation chain (RFC 8693 §4.1). The outermost
// actor is the party currently acting; nested ones acted before it.
type Actor struct {
	Sub string `json:"sub"`
	Act *Actor `json:"act,omitempty"`
}

// Chain returns the actors' subjects, current actor first.
func (a *Actor) Chain() []string {
	var out []string
	for ; a != nil; a = a.Act {
		out = append(out, a.Sub)
	}
	return out
}

// Depth is the number of actors in the chain (0 for no chain).
func (a *Actor) Depth() int { return len(a.Chain()) }

// Claims is the payload of a Tessera access token (RFC 9068 §2.2).
type Claims struct {
	jwt.Claims
	ClientID string `json:"client_id,omitempty"`
	// Scope is a space-separated list of granted scopes (RFC 8693 §4.2).
	Scope string `json:"scope,omitempty"`
	// Act is the delegation chain: who is acting on behalf of sub.
	Act *Actor `json:"act,omitempty"`
}

// Scopes returns the granted scopes as a slice.
func (c *Claims) Scopes() []string { return strings.Fields(c.Scope) }

// HasScope reports whether scope s was granted.
func (c *Claims) HasScope(s string) bool { return slices.Contains(c.Scopes(), s) }

// Config configures a Validator.
type Config struct {
	// Issuer is the exact expected iss value, e.g. "http://localhost:8080".
	Issuer string
	// Audience is this resource server's identifier; it must appear in aud.
	Audience string
	// Keys resolves the issuer's public keys by kid.
	Keys KeySource
	// RequireActor rejects tokens without an act claim. Resource servers set
	// it so a user's own token can't be used directly: agents must exchange
	// it for a delegated token first.
	RequireActor bool
	// Revocation, if set, is consulted after all local checks pass.
	Revocation RevocationChecker
	// SkipAudienceCheck disables the aud check. Only for the issuer itself
	// (introspection and revocation of its own tokens); never for resource servers.
	SkipAudienceCheck bool
	// Leeway tolerates small clock differences. Defaults to 10s.
	Leeway time.Duration
	// Now overrides the clock (tests). Defaults to time.Now.
	Now func() time.Time
}

// Validator checks access tokens. It is safe for concurrent use.
type Validator struct {
	cfg Config
}

// New returns a Validator. Issuer, Audience and Keys are required.
func New(cfg Config) (*Validator, error) {
	if cfg.Issuer == "" || cfg.Keys == nil || (cfg.Audience == "" && !cfg.SkipAudienceCheck) {
		return nil, errors.New("tokencheck: Issuer, Audience and Keys are required")
	}
	if cfg.Leeway == 0 {
		cfg.Leeway = 10 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Validator{cfg: cfg}, nil
}

// Validate verifies raw and returns its claims if it is a valid access token
// for this resource that grants every scope in required.
func (v *Validator) Validate(ctx context.Context, raw string, required ...string) (*Claims, error) {
	if raw == "" || len(raw) > maxTokenSize {
		return nil, invalid("missing or oversized token")
	}

	// Parsing with an explicit allow-list rejects "none", HS256, RS256, etc.
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{Algorithm})
	if err != nil {
		return nil, invalid("malformed or disallowed algorithm: %v", err)
	}
	if len(tok.Headers) != 1 {
		return nil, invalid("expected exactly one signature")
	}
	h := tok.Headers[0]

	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); !isAccessTokenType(typ) {
		return nil, invalid("typ %q is not %q", typ, TokenType)
	}
	if h.KeyID == "" {
		return nil, invalid("missing kid")
	}

	key, err := v.cfg.Keys.Key(ctx, h.KeyID)
	if err != nil {
		return nil, invalid("key %q: %v", h.KeyID, err)
	}

	var c Claims
	if err := tok.Claims(key, &c); err != nil {
		return nil, invalid("signature: %v", err)
	}

	switch {
	case c.Issuer == "":
		return nil, invalid("missing iss")
	case c.Subject == "":
		return nil, invalid("missing sub")
	case len(c.Audience) == 0:
		return nil, invalid("missing aud")
	case c.Expiry == nil:
		return nil, invalid("missing exp")
	case c.IssuedAt == nil:
		return nil, invalid("missing iat")
	case c.ID == "":
		return nil, invalid("missing jti")
	case c.ClientID == "":
		return nil, invalid("missing client_id")
	}

	expected := jwt.Expected{Issuer: v.cfg.Issuer, Time: v.cfg.Now()}
	if !v.cfg.SkipAudienceCheck {
		expected.AnyAudience = jwt.Audience{v.cfg.Audience}
	}
	if err := c.Claims.ValidateWithLeeway(expected, v.cfg.Leeway); err != nil {
		return nil, invalid("%v", err)
	}

	for a := c.Act; a != nil; a = a.Act {
		if a.Sub == "" {
			return nil, invalid("act claim without sub")
		}
	}
	if d := c.Act.Depth(); d > MaxChainDepth {
		return nil, invalid("delegation chain depth %d exceeds %d", d, MaxChainDepth)
	}
	if v.cfg.RequireActor && c.Act == nil {
		return nil, invalid("missing act: a delegated token is required")
	}

	// Revocation last: it may cost a network call, and only matters for
	// tokens that are otherwise valid.
	if v.cfg.Revocation != nil {
		active, err := v.cfg.Revocation.Active(ctx, raw, c.ID)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		if !active {
			return nil, invalid("token revoked")
		}
	}

	for _, s := range required {
		if !c.HasScope(s) {
			return nil, fmt.Errorf("%w: missing %q", ErrInsufficientScope, s)
		}
	}
	return &c, nil
}

// isAccessTokenType accepts "at+jwt" and its full media-type form
// "application/at+jwt", case-insensitively (RFC 9068 §4).
func isAccessTokenType(typ string) bool {
	typ = strings.ToLower(typ)
	return typ == TokenType || typ == "application/"+TokenType
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidToken, fmt.Sprintf(format, args...))
}
