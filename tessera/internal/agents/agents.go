// Package agents is Tessera's registry of AI agents: who they are, who owns
// them, the public key they log in with and the most they may ever be allowed.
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

var (
	ErrNotFound  = errors.New("agent not found")
	ErrNameTaken = errors.New("agent name already registered")
	ErrInvalid   = errors.New("invalid agent")
)

// Agent is a registered agent. ID is also its OAuth client_id.
type Agent struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Owner        string          `json:"owner"`
	PublicJWK    jose.JSONWebKey `json:"public_jwk"`
	ScopeCeiling []string        `json:"scope_ceiling"`
	Status       Status          `json:"status"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
	// TokensRevokedAt: every token involving this agent issued at or before
	// this time is revoked (set by the kill switch).
	TokensRevokedAt *time.Time `json:"tokens_revoked_at,omitempty"`
}

// PublicKey returns the agent's ES256 verification key.
func (a *Agent) PublicKey() *ecdsa.PublicKey {
	k, _ := a.PublicJWK.Key.(*ecdsa.PublicKey)
	return k
}

// NewAgent is the input for registering an agent.
type NewAgent struct {
	Name         string          `json:"name"`
	Owner        string          `json:"owner"`
	PublicJWK    json.RawMessage `json:"public_jwk"`
	ScopeCeiling []string        `json:"scope_ceiling"`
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
	name, owner := strings.TrimSpace(n.Name), strings.TrimSpace(n.Owner)
	switch {
	case name == "" || len(name) > 100:
		return jose.JSONWebKey{}, nil, fmt.Errorf("%w: name must be 1-100 characters", ErrInvalid)
	case owner == "" || len(owner) > 200:
		return jose.JSONWebKey{}, nil, fmt.Errorf("%w: owner must be 1-200 characters", ErrInvalid)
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

const columns = "id, name, owner, public_jwk, scope_ceiling, status, created_at, updated_at, tokens_revoked_at"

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
	id, err := newID()
	if err != nil {
		return nil, err
	}
	row := s.pool.QueryRow(ctx,
		`INSERT INTO agents (id, name, owner, public_jwk, scope_ceiling)
		 VALUES ($1, $2, $3, $4, $5) RETURNING `+columns,
		id, strings.TrimSpace(n.Name), strings.TrimSpace(n.Owner), jwkJSON, ceiling)
	a, err := scan(row)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation
		return nil, ErrNameTaken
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
	return scan(s.pool.QueryRow(ctx,
		"UPDATE agents SET status = $2, updated_at = now() WHERE id = $1 RETURNING "+columns, id, st))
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
	err := row.Scan(&a.ID, &a.Name, &a.Owner, &jwkJSON, &a.ScopeCeiling, &a.Status, &a.CreatedAt, &a.UpdatedAt, &a.TokensRevokedAt)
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
