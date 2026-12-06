// Package consent records which scopes each user has agreed to give each
// client. In 1d, "user consent" is one of the three sets intersected to
// decide a delegated token's scopes.
package consent

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Get returns the scopes userID has granted clientID (empty if none).
func (s *Store) Get(ctx context.Context, userID, clientID string) ([]string, error) {
	var scopes []string
	err := s.pool.QueryRow(ctx, "SELECT scopes FROM consents WHERE user_id = $1 AND client_id = $2", userID, clientID).
		Scan(&scopes)
	if errors.Is(err, pgx.ErrNoRows) {
		return []string{}, nil
	}
	return scopes, err
}

// Grant adds scopes to what userID has granted clientID and returns the new
// total. Consent only grows here; withdrawing it is a later feature.
func (s *Store) Grant(ctx context.Context, userID, clientID string, scopes []string) ([]string, error) {
	var total []string
	err := s.pool.QueryRow(ctx,
		`INSERT INTO consents (user_id, client_id, scopes) VALUES ($1, $2, $3)
		 ON CONFLICT (user_id, client_id) DO UPDATE SET
		   scopes = ARRAY(SELECT DISTINCT s FROM unnest(consents.scopes || EXCLUDED.scopes) AS s ORDER BY s),
		   updated_at = now()
		 RETURNING scopes`,
		userID, clientID, scopes).Scan(&total)
	return total, err
}
