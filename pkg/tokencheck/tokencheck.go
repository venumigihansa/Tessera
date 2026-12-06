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
//   - every required scope must be granted
//
// Errors wrap either ErrInvalidToken (respond 401) or ErrInsufficientScope
// (respond 403 with error="insufficient_scope", RFC 6750 §3.1).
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

var (
	// ErrInvalidToken means the token must not be trusted at all (HTTP 401).
	ErrInvalidToken = errors.New("invalid token")
	// ErrInsufficientScope means the token is valid but lacks a required scope (HTTP 403).
	ErrInsufficientScope = errors.New("insufficient scope")
)

// Claims is the payload of a Tessera access token (RFC 9068 §2.2).
type Claims struct {
	jwt.Claims
	ClientID string `json:"client_id,omitempty"`
	// Scope is a space-separated list of granted scopes (RFC 8693 §4.2).
	Scope string `json:"scope,omitempty"`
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
	if cfg.Issuer == "" || cfg.Audience == "" || cfg.Keys == nil {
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

	err = c.Claims.ValidateWithLeeway(jwt.Expected{
		Issuer:      v.cfg.Issuer,
		AnyAudience: jwt.Audience{v.cfg.Audience},
		Time:        v.cfg.Now(),
	}, v.cfg.Leeway)
	if err != nil {
		return nil, invalid("%v", err)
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
