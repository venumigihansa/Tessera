// Package clients stores pre-registered OAuth clients: the apps (such as the
// agent's chat app) that users log in through.
package clients

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tessera-agent-id/tessera/tessera/internal/scope"
)

var ErrNotFound = errors.New("client not found")

// Client is a public OAuth client: it has no secret, so PKCE is mandatory.
type Client struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	RedirectURIs  []string `json:"redirect_uris"`
	AllowedScopes []string `json:"allowed_scopes"`
}

// HasRedirectURI reports whether uri is registered, by exact string
// comparison (RFC 9700 §2.1: no prefix or pattern matching).
func (c *Client) HasRedirectURI(uri string) bool { return slices.Contains(c.RedirectURIs, uri) }

// Validate checks a client definition.
func (c *Client) Validate() error {
	if c.ID == "" || c.Name == "" || len(c.RedirectURIs) == 0 || len(c.AllowedScopes) == 0 {
		return errors.New("client needs id, name, redirect_uris and allowed_scopes")
	}
	if err := scope.Validate(c.AllowedScopes); err != nil {
		return err
	}
	for _, r := range c.RedirectURIs {
		if err := validateRedirectURI(r); err != nil {
			return fmt.Errorf("redirect_uri %q: %w", r, err)
		}
	}
	return nil
}

// validateRedirectURI: absolute, no fragment, https, or http only for
// loopback addresses (RFC 9700 §2.1, RFC 8252 §7.3).
func validateRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return errors.New("must be an absolute URL")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return errors.New("must not contain a fragment")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
			return nil
		}
		return errors.New("http is only allowed for loopback addresses")
	default:
		return errors.New("scheme must be https (or http for loopback)")
	}
}

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// Get returns the client with the given ID.
func (s *Store) Get(ctx context.Context, id string) (*Client, error) {
	var c Client
	err := s.pool.QueryRow(ctx, "SELECT id, name, redirect_uris, allowed_scopes FROM clients WHERE id = $1", id).
		Scan(&c.ID, &c.Name, &c.RedirectURIs, &c.AllowedScopes)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &c, err
}

// Upsert creates or updates a client. Used by the dev seed.
func (s *Store) Upsert(ctx context.Context, c Client) error {
	if err := c.Validate(); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx,
		`INSERT INTO clients (id, name, redirect_uris, allowed_scopes) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name,
		   redirect_uris = EXCLUDED.redirect_uris, allowed_scopes = EXCLUDED.allowed_scopes`,
		c.ID, c.Name, c.RedirectURIs, c.AllowedScopes)
	return err
}
