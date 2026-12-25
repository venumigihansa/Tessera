// Package revocation decides whether a token Tessera issued has been revoked.
//
// A token is revoked if its jti was revoked (RFC 7009); if any agent it
// involves (the agent itself for an agent token, or anyone in a delegated
// token's act chain) has been revoked since the token was issued, has
// expired, or no longer exists; or if the user it is about was offboarded
// since it was issued.
package revocation

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

// AgentPrefix marks agent IDs (see tessera/internal/agents).
const AgentPrefix = "agt_"

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// RevokeJTI revokes one token. expires is when the token would expire anyway;
// the record is kept until then.
func (s *Store) RevokeJTI(ctx context.Context, jti string, expires time.Time, reason string) error {
	if _, err := s.pool.Exec(ctx, "DELETE FROM revoked_tokens WHERE expires_at < now()"); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx,
		`INSERT INTO revoked_tokens (jti, expires_at, reason) VALUES ($1, $2, $3) ON CONFLICT (jti) DO NOTHING`,
		jti, expires, reason)
	return err
}

// Agents returns the agent IDs a token involves.
func Agents(c *tokencheck.Claims) []string {
	var ids []string
	add := func(id string) {
		if strings.HasPrefix(id, AgentPrefix) {
			for _, x := range ids {
				if x == id {
					return
				}
			}
			ids = append(ids, id)
		}
	}
	add(c.Subject)
	add(c.ClientID)
	for _, id := range c.Act.Chain() {
		add(id)
	}
	return ids
}

// Revoked reports whether a validly signed token has been revoked, and why.
func (s *Store) Revoked(ctx context.Context, c *tokencheck.Claims) (bool, string, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM revoked_tokens WHERE jti = $1)", c.ID).Scan(&exists); err != nil {
		return false, "", err
	}
	if exists {
		return true, "token revoked", nil
	}

	iat := c.IssuedAt.Time()
	// iat has one-second resolution: anything issued in the revocation's
	// second or before is treated as revoked.
	revokedSince := func(at *time.Time) bool { return at != nil && !iat.After(at.Truncate(time.Second)) }

	var offboardedAt *time.Time
	err := s.pool.QueryRow(ctx, "SELECT offboarded_at FROM users WHERE id = $1", c.Subject).Scan(&offboardedAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, "", err
	}
	if revokedSince(offboardedAt) {
		return true, "user " + c.Subject + " offboarded", nil
	}

	ids := Agents(c)
	if len(ids) == 0 {
		return false, "", nil
	}
	rows, err := s.pool.Query(ctx, "SELECT id, tokens_revoked_at, expires_at FROM agents WHERE id = ANY($1)", ids)
	if err != nil {
		return false, "", err
	}
	defer rows.Close()
	found := map[string]bool{}
	now := time.Now()
	for rows.Next() {
		var id string
		var revokedAt *time.Time
		var expiresAt time.Time
		if err := rows.Scan(&id, &revokedAt, &expiresAt); err != nil {
			return false, "", err
		}
		found[id] = true
		if revokedSince(revokedAt) {
			return true, "agent " + id + " revoked", nil
		}
		if !now.Before(expiresAt) {
			return true, "agent " + id + " expired", nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, "", err
	}
	for _, id := range ids {
		if !found[id] {
			return true, "agent " + id + " no longer exists", nil
		}
	}
	return false, "", nil
}
