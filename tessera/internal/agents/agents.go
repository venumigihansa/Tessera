// Package agents is Tessera's registry of AI agents: who they are, the human
// accountable for them (sponsor), the public key they log in with, the most
// they may ever be allowed, and when they expire.
package agents

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/scope"
)

// Status is an agent's lifecycle state.
type Status string

const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

// Lifetimes: an agent expires DefaultLifetime after registration unless
// another expiry is given, and never more than MaxLifetime ahead.
const (
	DefaultLifetime = 90 * 24 * time.Hour
	MaxLifetime     = 90 * 24 * time.Hour
)

var (
	ErrNotFound = errors.New("agent not found")
	// ErrNotSponsor: only the agent's sponsor may recertify it.
	ErrNotSponsor = errors.New("only the agent's sponsor may do this")
	ErrNameTaken  = errors.New("agent name already registered")
	ErrInvalid    = errors.New("invalid agent")
)

// Agent is a registered agent. ID is also its OAuth client_id.
type Agent struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Sponsor is the user accountable for the agent (empty only for
	// disabled agents registered before sponsors existed).
	Sponsor      string          `json:"sponsor"`
	PublicJWK    jose.JSONWebKey `json:"public_jwk"`
	ScopeCeiling []string        `json:"scope_ceiling"`
	Status       Status          `json:"status"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
	// TokensRevokedAt: every token involving this agent issued at or before
	// this time is revoked (set by the kill switch).
	TokensRevokedAt *time.Time `json:"tokens_revoked_at,omitempty"`
	// ExpiresAt: after this the agent gets no tokens until recertified.
	ExpiresAt     time.Time  `json:"expires_at"`
	RecertifiedAt *time.Time `json:"recertified_at,omitempty"`
}

// Usable reports whether the agent may get tokens now, and if not, why.
func (a *Agent) Usable(now time.Time) (bool, string) {
	switch {
	case a.Status != StatusActive:
		return false, "agent is " + string(a.Status)
	case a.Sponsor == "":
		return false, "agent has no sponsor"
	case !now.Before(a.ExpiresAt):
		return false, "agent expired at " + a.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return true, ""
}

// PublicKey returns the agent's ES256 verification key.
func (a *Agent) PublicKey() *ecdsa.PublicKey {
	k, _ := a.PublicJWK.Key.(*ecdsa.PublicKey)
	return k
}

// NewAgent is the input for registering an agent.
type NewAgent struct {
	Name string `json:"name"`
	// Sponsor is required: the ID of an existing, not offboarded user.
	Sponsor      string          `json:"sponsor"`
	PublicJWK    json.RawMessage `json:"public_jwk"`
	ScopeCeiling []string        `json:"scope_ceiling"`
	// ExpiresAt is optional (default: DefaultLifetime from now).
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// ParsePublicJWK accepts only a public EC P-256 key and returns it normalised:
// alg ES256, use sig, kid = RFC 7638 thumbprint.
func ParsePublicJWK(raw []byte) (jose.JSONWebKey, error) {
	var jwk jose.JSONWebKey
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return jose.JSONWebKey{}, fmt.Errorf("%w: public_jwk: %v", ErrInvalid, err)
	}
	if !jwk.IsPublic() {
		return jose.JSONWebKey{}, fmt.Errorf("%w: public_jwk must not contain private key material", ErrInvalid)
	}
	pub, ok := jwk.Key.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return jose.JSONWebKey{}, fmt.Errorf("%w: public_jwk must be an EC P-256 key", ErrInvalid)
	}
	if jwk.Algorithm != "" && jwk.Algorithm != string(tokencheck.Algorithm) {
		return jose.JSONWebKey{}, fmt.Errorf("%w: public_jwk alg must be ES256", ErrInvalid)
	}
	out := jose.JSONWebKey{Key: pub, Algorithm: string(tokencheck.Algorithm), Use: "sig"}
	tp, err := out.Thumbprint(crypto.SHA256)
	if err != nil {
		return jose.JSONWebKey{}, err
	}
	out.KeyID = base64.RawURLEncoding.EncodeToString(tp)
	return out, nil
}

func (n NewAgent) validate() (jose.JSONWebKey, []string, error) {
	name, sponsor := strings.TrimSpace(n.Name), strings.TrimSpace(n.Sponsor)
	switch {
	case name == "" || len(name) > 100:
		return jose.JSONWebKey{}, nil, fmt.Errorf("%w: name must be 1-100 characters", ErrInvalid)
	case sponsor == "":
		return jose.JSONWebKey{}, nil, fmt.Errorf("%w: sponsor (a user ID) is required: every agent needs an accountable human", ErrInvalid)
	case len(n.ScopeCeiling) == 0:
		return jose.JSONWebKey{}, nil, fmt.Errorf("%w: scope_ceiling must not be empty", ErrInvalid)
	}
	ceiling := scope.Parse(scope.Join(n.ScopeCeiling))
	if err := scope.Validate(ceiling); err != nil {
		return jose.JSONWebKey{}, nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	jwk, err := ParsePublicJWK(n.PublicJWK)
	if err != nil {
		return jose.JSONWebKey{}, nil, err
	}
	return jwk, ceiling, nil
}

// Store persists agents in Postgres.
type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

const columns = "id, name, COALESCE(sponsor, ''), public_jwk, scope_ceiling, status, created_at, updated_at, tokens_revoked_at, expires_at, recertified_at"

// Create registers a new, active agent.
func (s *Store) Create(ctx context.Context, n NewAgent) (*Agent, error) {
	jwk, ceiling, err := n.validate()
	if err != nil {
		return nil, err
	}
	jwkJSON, err := json.Marshal(jwk)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	expires := now.Add(DefaultLifetime)
	if n.ExpiresAt != nil {
		expires = *n.ExpiresAt
	}
	if err := checkExpiry(now, expires); err != nil {
		return nil, err
	}
	id, err := newID()
	if err != nil {
		return nil, err
	}
	// The sponsor must be a current user: the INSERT ... SELECT inserts
	// nothing if they don't exist or were offboarded.
	row := s.pool.QueryRow(ctx,
		`INSERT INTO agents (id, name, sponsor, public_jwk, scope_ceiling, expires_at)
		 SELECT $1, $2, u.id, $4, $5, $6 FROM users u WHERE u.id = $3 AND u.offboarded_at IS NULL
		 RETURNING `+columns,
		id, strings.TrimSpace(n.Name), strings.TrimSpace(n.Sponsor), jwkJSON, ceiling, expires)
	a, err := scan(row)
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == "23505": // unique_violation
		return nil, ErrNameTaken
	case errors.Is(err, ErrNotFound):
		return nil, fmt.Errorf("%w: sponsor %q is not a current user", ErrInvalid, n.Sponsor)
	}
	return a, err
}

// Get returns the agent with the given ID.
func (s *Store) Get(ctx context.Context, id string) (*Agent, error) {
	return scan(s.pool.QueryRow(ctx, "SELECT "+columns+" FROM agents WHERE id = $1", id))
}

// List returns all agents, oldest first.
func (s *Store) List(ctx context.Context) ([]*Agent, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+columns+" FROM agents ORDER BY created_at, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Agent{}
	for rows.Next() {
		a, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetStatus enables or disables an agent and returns the updated record.
func (s *Store) SetStatus(ctx context.Context, id string, st Status) (*Agent, error) {
	if st != StatusActive && st != StatusDisabled {
		return nil, fmt.Errorf("%w: status %q", ErrInvalid, st)
	}
	// Enabling also needs a sponsor who is still a current user, so an
	// agent whose sponsor was offboarded can't be switched back on.
	a, err := scan(s.pool.QueryRow(ctx,
		`UPDATE agents SET status = $2, updated_at = now() WHERE id = $1
		 AND ($2 = 'disabled' OR EXISTS (SELECT 1 FROM users u WHERE u.id = agents.sponsor AND u.offboarded_at IS NULL))
		 RETURNING `+columns, id, st))
	if errors.Is(err, ErrNotFound) && st == StatusActive {
		if _, gerr := s.Get(ctx, id); gerr == nil {
			return nil, fmt.Errorf("%w: the agent's sponsor is not a current user; register a new agent with a new sponsor", ErrInvalid)
		}
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23514" { // check_violation: no sponsor
		return nil, fmt.Errorf("%w: an agent without a sponsor can't be enabled", ErrInvalid)
	}
	return a, err
}

// Recertify extends an agent's life. Only its sponsor may do it, and not
// beyond MaxLifetime from now. It doesn't re-enable a disabled agent.
func (s *Store) Recertify(ctx context.Context, id, sponsor string, until time.Time) (*Agent, error) {
	if err := checkExpiry(time.Now(), until); err != nil {
		return nil, err
	}
	a, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if a.Sponsor == "" || a.Sponsor != sponsor {
		return nil, ErrNotSponsor
	}
	return scan(s.pool.QueryRow(ctx,
		`UPDATE agents SET expires_at = $3, recertified_at = now(), updated_at = now()
		 WHERE id = $1 AND sponsor = $2 RETURNING `+columns, id, sponsor, until))
}

// RevokeSponsoredBy runs the kill switch on every agent a user sponsors
// (offboarding) and returns their IDs.
func (s *Store) RevokeSponsoredBy(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.pool.Query(ctx,
		`UPDATE agents SET status = 'disabled', tokens_revoked_at = now(), updated_at = now()
		 WHERE sponsor = $1 RETURNING id`, userID)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if ids == nil {
		ids = []string{}
	}
	return ids, err
}

func checkExpiry(now, expires time.Time) error {
	switch {
	case !expires.After(now):
		return fmt.Errorf("%w: expires_at must be in the future", ErrInvalid)
	case expires.After(now.Add(MaxLifetime + time.Minute)):
		return fmt.Errorf("%w: expires_at may be at most %d days ahead", ErrInvalid, int(MaxLifetime.Hours()/24))
	}
	return nil
}

// Revoke is the kill switch: the agent is disabled (no new tokens) and every
// token it is part of, issued up to now, becomes invalid.
func (s *Store) Revoke(ctx context.Context, id string) (*Agent, error) {
	return scan(s.pool.QueryRow(ctx,
		`UPDATE agents SET status = 'disabled', tokens_revoked_at = now(), updated_at = now()
		 WHERE id = $1 RETURNING `+columns, id))
}

// Delete removes an agent.
func (s *Store) Delete(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, "DELETE FROM agents WHERE id = $1", id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func scan(row pgx.Row) (*Agent, error) {
	var a Agent
	var jwkJSON []byte
	err := row.Scan(&a.ID, &a.Name, &a.Sponsor, &jwkJSON, &a.ScopeCeiling, &a.Status, &a.CreatedAt, &a.UpdatedAt,
		&a.TokensRevokedAt, &a.ExpiresAt, &a.RecertifiedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := a.PublicJWK.UnmarshalJSON(jwkJSON); err != nil {
		return nil, fmt.Errorf("agent %s: stored key: %w", a.ID, err)
	}
	return &a, nil
}

// newID returns "agt_" followed by 96 random bits in hex.
func newID() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "agt_" + hex.EncodeToString(b), nil
}
