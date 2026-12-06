// Package session stores browser login sessions. The cookie holds a random
// token; the database holds only its SHA-256 hash, so a database leak does not
// leak usable sessions.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultTTL is how long a login lasts.
const DefaultTTL = 8 * time.Hour

var ErrNotFound = errors.New("session not found or expired")

type Store struct {
	pool *pgxpool.Pool
	ttl  time.Duration
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool, ttl: DefaultTTL} }

// Create starts a session for userID and returns the cookie value.
func (s *Store) Create(ctx context.Context, userID string) (token string, expires time.Time, err error) {
	token, err = RandomToken()
	if err != nil {
		return "", time.Time{}, err
	}
	expires = time.Now().Add(s.ttl)
	if _, err := s.pool.Exec(ctx, "DELETE FROM sessions WHERE expires_at < now()"); err != nil {
		return "", time.Time{}, err
	}
	_, err = s.pool.Exec(ctx, "INSERT INTO sessions (id_hash, user_id, expires_at) VALUES ($1, $2, $3)",
		hash(token), userID, expires)
	return token, expires, err
}

// Lookup returns the user ID for a cookie value.
func (s *Store) Lookup(ctx context.Context, token string) (string, error) {
	if token == "" {
		return "", ErrNotFound
	}
	var userID string
	err := s.pool.QueryRow(ctx, "SELECT user_id FROM sessions WHERE id_hash = $1 AND expires_at > now()", hash(token)).
		Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return userID, err
}

// Delete ends a session.
func (s *Store) Delete(ctx context.Context, token string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM sessions WHERE id_hash = $1", hash(token))
	return err
}

// RandomToken returns 256 random bits, base64url-encoded (43 characters).
func RandomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}
