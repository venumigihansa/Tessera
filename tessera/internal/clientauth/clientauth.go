// Package clientauth verifies private_key_jwt client assertions
// (RFC 7523 §3) so agents can log in without a shared secret.
package clientauth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/agents"
)

// MaxLifetime is the longest an assertion may be valid for.
const MaxLifetime = 5 * time.Minute

const maxAssertionSize = 8 << 10

var (
	// ErrInvalidClient means authentication failed (respond 401 invalid_client).
	// Any other error from Verify is an internal failure (respond 500).
	ErrInvalidClient = errors.New("invalid client")
	// ErrReplay is returned by a ReplayStore when a jti was already used.
	ErrReplay = errors.New("assertion already used")
)

// AgentLookup finds a registered agent by ID. *agents.Store satisfies it.
type AgentLookup interface {
	Get(ctx context.Context, id string) (*agents.Agent, error)
}

// ReplayStore records used assertion IDs. MarkUsed returns ErrReplay if the
// (clientID, jti) pair was seen before.
type ReplayStore interface {
	MarkUsed(ctx context.Context, clientID, jti string, expires time.Time) error
}

// Config configures a Verifier.
type Config struct {
	Agents AgentLookup
	Replay ReplayStore
	// Audiences are the accepted aud values: Tessera's issuer URL and token endpoint.
	Audiences []string
	Leeway    time.Duration    // default 10s
	Now       func() time.Time // default time.Now
}

// Verifier checks client assertions. It is safe for concurrent use.
type Verifier struct {
	cfg Config
}

func New(cfg Config) *Verifier {
	if cfg.Leeway == 0 {
		cfg.Leeway = 10 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Verifier{cfg: cfg}
}

// Verify authenticates the agent that signed assertion and returns it.
func (v *Verifier) Verify(ctx context.Context, assertion string) (*agents.Agent, error) {
	if assertion == "" || len(assertion) > maxAssertionSize {
		return nil, invalid("missing or oversized assertion")
	}

	// Only ES256: rejects "none", HMAC and RSA before anything else happens.
	tok, err := jwt.ParseSigned(assertion, []jose.SignatureAlgorithm{tokencheck.Algorithm})
	if err != nil {
		return nil, invalid("malformed or disallowed algorithm: %v", err)
	}
	if len(tok.Headers) != 1 {
		return nil, invalid("expected exactly one signature")
	}
	// An access token must never double as a login credential.
	if typ, _ := tok.Headers[0].ExtraHeaders[jose.HeaderType].(string); strings.HasSuffix(strings.ToLower(typ), "at+jwt") {
		return nil, invalid("access tokens are not client assertions")
	}

	// Read iss (unverified) only to know whose key to verify with.
	var unverified jwt.Claims
	if err := tok.UnsafeClaimsWithoutVerification(&unverified); err != nil {
		return nil, invalid("claims: %v", err)
	}
	clientID := unverified.Issuer
	if clientID == "" || unverified.Subject != clientID {
		return nil, invalid("iss and sub must both equal the client_id")
	}

	agent, err := v.cfg.Agents.Get(ctx, clientID)
	if errors.Is(err, agents.ErrNotFound) {
		return nil, invalid("unknown agent %q", clientID)
	}
	if err != nil {
		return nil, fmt.Errorf("look up agent: %w", err)
	}
	if agent.Status != agents.StatusActive {
		return nil, invalid("agent %q is %s", clientID, agent.Status)
	}
	pub := agent.PublicKey()
	if pub == nil {
		return nil, fmt.Errorf("agent %q has no usable public key", clientID)
	}

	// Now verify the signature with that agent's registered key.
	var c jwt.Claims
	if err := tok.Claims(pub, &c); err != nil {
		return nil, invalid("signature: %v", err)
	}
	if c.Expiry == nil {
		return nil, invalid("missing exp")
	}
	if c.ID == "" {
		return nil, invalid("missing jti")
	}

	now := v.cfg.Now()
	if err := c.ValidateWithLeeway(jwt.Expected{
		Issuer:      clientID,
		Subject:     clientID,
		AnyAudience: v.cfg.Audiences,
		Time:        now,
	}, v.cfg.Leeway); err != nil {
		return nil, invalid("%v", err)
	}

	exp := c.Expiry.Time()
	if exp.Sub(now) > MaxLifetime+v.cfg.Leeway {
		return nil, invalid("assertion lifetime exceeds %s", MaxLifetime)
	}
	if c.IssuedAt != nil && exp.Sub(c.IssuedAt.Time()) > MaxLifetime {
		return nil, invalid("assertion lifetime exceeds %s", MaxLifetime)
	}

	// Last: burn the jti. Done after every other check so only genuinely
	// valid assertions consume replay-store entries.
	switch err := v.cfg.Replay.MarkUsed(ctx, clientID, c.ID, exp.Add(v.cfg.Leeway)); {
	case errors.Is(err, ErrReplay):
		return nil, invalid("replayed jti")
	case err != nil:
		return nil, fmt.Errorf("record jti: %w", err)
	}
	return agent, nil
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidClient, fmt.Sprintf(format, args...))
}

// PGReplayStore is a ReplayStore backed by the used_client_assertions table.
type PGReplayStore struct {
	pool *pgxpool.Pool
}

func NewPGReplayStore(pool *pgxpool.Pool) *PGReplayStore { return &PGReplayStore{pool: pool} }

func (s *PGReplayStore) MarkUsed(ctx context.Context, clientID, jti string, expires time.Time) error {
	// Opportunistic cleanup: expired entries can't be replayed anyway.
	if _, err := s.pool.Exec(ctx, "DELETE FROM used_client_assertions WHERE expires_at < now()"); err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx,
		`INSERT INTO used_client_assertions (client_id, jti, expires_at) VALUES ($1, $2, $3)
		 ON CONFLICT DO NOTHING`, clientID, jti, expires)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrReplay
	}
	return nil
}
