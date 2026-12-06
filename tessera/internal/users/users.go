// Package users stores the people who log in to Tessera and delegate to agents.
package users

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrNotFound = errors.New("user not found")
	// ErrInvalidCredentials is returned for an unknown username or a wrong
	// password alike, so callers can't tell which one it was.
	ErrInvalidCredentials = errors.New("invalid username or password")
)

// HashCost is the bcrypt work factor. Tests lower it to keep runs fast;
// production uses the default.
var HashCost = bcrypt.DefaultCost

type User struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Email       string    `json:"email"`
	CreatedAt   time.Time `json:"created_at"`
}

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

const columns = "id, username, display_name, email, created_at"

// Get returns the user with the given ID.
func (s *Store) Get(ctx context.Context, id string) (*User, error) {
	var u User
	err := s.pool.QueryRow(ctx, "SELECT "+columns+" FROM users WHERE id = $1", id).
		Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

// Authenticate checks a username and password.
func (s *Store) Authenticate(ctx context.Context, username, password string) (*User, error) {
	var u User
	var hash string
	err := s.pool.QueryRow(ctx, "SELECT "+columns+", password_hash FROM users WHERE username = $1", username).
		Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.CreatedAt, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		// Still do a bcrypt comparison so an unknown username takes as long
		// as a wrong password (no username probing by timing).
		_ = bcrypt.CompareHashAndPassword(dummyHash(), []byte(password))
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return nil, ErrInvalidCredentials
	}
	return &u, nil
}

// NewUser is the input for EnsureUser.
type NewUser struct {
	ID, Username, DisplayName, Email, Password string
}

// EnsureUser creates the user if no user with that ID exists. Used by the dev seed.
func (s *Store) EnsureUser(ctx context.Context, n NewUser) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(n.Password), HashCost)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO users (id, username, display_name, email, password_hash)
		 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (id) DO NOTHING`,
		n.ID, n.Username, n.DisplayName, n.Email, string(hash))
	return err
}

var (
	dummyOnce sync.Once
	dummy     []byte
)

func dummyHash() []byte {
	dummyOnce.Do(func() {
		dummy, _ = bcrypt.GenerateFromPassword([]byte("timing-equaliser"), HashCost)
	})
	return dummy
}
