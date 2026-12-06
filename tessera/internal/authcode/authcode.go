// Package authcode issues and redeems OAuth authorization codes: short-lived,
// single-use, and bound to a PKCE challenge (RFC 7636, RFC 9700).
package authcode

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tessera-agent-id/tessera/tessera/internal/session"
)

// TTL is how long a code may wait before being exchanged.
const TTL = 60 * time.Second

var (
	// ErrInvalid: unknown or expired code.
	ErrInvalid = errors.New("invalid or expired authorization code")
	// ErrReused: the code was already redeemed, a sign it was stolen.
	ErrReused = errors.New("authorization code already used")
)

// Code is what an authorization code stands for.
type Code struct {
	ClientID      string
	UserID        string
	RedirectURI   string
	Scopes        []string
	Resource      string
	CodeChallenge string
	ExpiresAt     time.Time
	IssuedJTI     string // set once a token has been issued from it
}

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Create stores c and returns the code to hand to the client.
func (s *Store) Create(ctx context.Context, c Code) (string, error) {
	raw, err := session.RandomToken()
	if err != nil {
		return "", err
	}
	// Keep recently expired codes for a while so late reuse is still detected.
	if _, err := s.pool.Exec(ctx, "DELETE FROM auth_codes WHERE expires_at < now() - interval '1 hour'"); err != nil {
		return "", err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO auth_codes (code_hash, client_id, user_id, redirect_uri, scopes, resource, code_challenge, expires_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		hash(raw), c.ClientID, c.UserID, c.RedirectURI, c.Scopes, c.Resource, c.CodeChallenge, time.Now().Add(TTL))
	return raw, err
}

// Redeem marks the code used and returns what it stands for. It succeeds at
// most once per code: the UPDATE ... WHERE used_at IS NULL is atomic, so two
// simultaneous redemptions cannot both win. On ErrReused, the returned Code
// (if non-nil) carries the IssuedJTI of the token issued the first time.
func (s *Store) Redeem(ctx context.Context, raw string) (*Code, error) {
	if raw == "" {
		return nil, ErrInvalid
	}
	h := hash(raw)
	var c Code
	err := s.pool.QueryRow(ctx,
		`UPDATE auth_codes SET used_at = now()
		 WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()
		 RETURNING client_id, user_id, redirect_uri, scopes, resource, code_challenge, expires_at`, h).
		Scan(&c.ClientID, &c.UserID, &c.RedirectURI, &c.Scopes, &c.Resource, &c.CodeChallenge, &c.ExpiresAt)
	if err == nil {
		return &c, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}

	// Not redeemable: find out whether it was already used.
	var used *time.Time
	var jti *string
	err = s.pool.QueryRow(ctx, "SELECT client_id, user_id, used_at, issued_jti FROM auth_codes WHERE code_hash = $1", h).
		Scan(&c.ClientID, &c.UserID, &used, &jti)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	if used != nil {
		if jti != nil {
			c.IssuedJTI = *jti
		}
		return &c, ErrReused
	}
	return nil, ErrInvalid // expired, never used
}

// SetIssuedJTI records which token was issued from the code.
func (s *Store) SetIssuedJTI(ctx context.Context, raw, jti string) error {
	_, err := s.pool.Exec(ctx, "UPDATE auth_codes SET issued_jti = $2 WHERE code_hash = $1", hash(raw), jti)
	return err
}

var (
	// S256 challenges are base64url(SHA-256(...)): always 43 characters.
	challengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	// RFC 7636 §4.1: 43-128 unreserved characters.
	verifierRE = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

// ValidChallenge reports whether c looks like an S256 code challenge.
func ValidChallenge(c string) bool { return challengeRE.MatchString(c) }

// VerifyPKCE checks a code_verifier against the stored S256 challenge.
func VerifyPKCE(verifier, challenge string) bool {
	if !verifierRE.MatchString(verifier) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

func hash(raw string) []byte {
	h := sha256.Sum256([]byte(raw))
	return h[:]
}
