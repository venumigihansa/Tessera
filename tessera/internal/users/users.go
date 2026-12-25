// Package users stores the people who log in to Tessera and delegate to agents.
package users

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrNotFound = errors.New("user not found")
	// ErrInvalidCredentials is returned for an unknown username or a wrong
	// password alike, so callers can't tell which one it was.
	ErrInvalidCredentials = errors.New("invalid username or password")
	// ErrInvalid wraps validation errors from Create.
	ErrInvalid = errors.New("invalid user")
	// ErrExists means the username or email is taken.
	ErrExists = errors.New("user already exists")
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
	// OffboardedAt is set when the user leaves: no logins, no sponsoring,
	// and every token about them issued before it is revoked.
	OffboardedAt *time.Time `json:"offboarded_at,omitempty"`
}

// Active reports whether the user has not been offboarded.
func (u *User) Active() bool { return u.OffboardedAt == nil }

type Store struct {
	pool *pgxpool.Pool
}

func NewStore(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

const columns = "id, username, display_name, email, created_at, offboarded_at"

// Get returns the user with the given ID.
func (s *Store) Get(ctx context.Context, id string) (*User, error) {
	var u User
	err := s.pool.QueryRow(ctx, "SELECT "+columns+" FROM users WHERE id = $1", id).
		Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.CreatedAt, &u.OffboardedAt)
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
		Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.CreatedAt, &u.OffboardedAt, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		// Still do a bcrypt comparison so an unknown username takes as long
		// as a wrong password (no username probing by timing).
		_ = bcrypt.CompareHashAndPassword(dummyHash(), []byte(password))
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, err
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil || !u.Active() {
		return nil, ErrInvalidCredentials
	}
	return &u, nil
}

// List returns all users, by username.
func (s *Store) List(ctx context.Context) ([]*User, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+columns+" FROM users ORDER BY username")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*User, error) {
		var u User
		err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.CreatedAt, &u.OffboardedAt)
		return &u, err
	})
}

// Offboard marks the user as gone and ends their browser sessions. It is
// idempotent: offboarding twice keeps the first time.
func (s *Store) Offboard(ctx context.Context, id string) (*User, error) {
	var u User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx,
			`UPDATE users SET offboarded_at = COALESCE(offboarded_at, now()) WHERE id = $1 RETURNING `+columns, id).
			Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.CreatedAt, &u.OffboardedAt)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1", id)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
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

var usernameRE = regexp.MustCompile(`^[a-z][a-z0-9._-]{1,31}$`)

// Create adds a user with a generated ID (usr_<random>). Used by the admin API.
func (s *Store) Create(ctx context.Context, n NewUser) (*User, error) {
	if !usernameRE.MatchString(n.Username) {
		return nil, fmt.Errorf("%w: username must be 2-32 lower-case letters, digits, '.', '_' or '-'", ErrInvalid)
	}
	if a, err := mail.ParseAddress(n.Email); err != nil || a.Address != n.Email || a.Name != "" {
		return nil, fmt.Errorf("%w: email must be a plain address", ErrInvalid)
	}
	if len(n.Password) < 8 || len(n.Password) > 72 {
		return nil, fmt.Errorf("%w: password must be 8-72 characters", ErrInvalid)
	}
	if n.DisplayName == "" {
		n.DisplayName = n.Username
	}
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(n.Password), HashCost)
	if err != nil {
		return nil, err
	}
	row := s.pool.QueryRow(ctx,
		`INSERT INTO users (id, username, display_name, email, password_hash)
		 VALUES ($1, $2, $3, $4, $5) RETURNING `+columns,
		"usr_"+hex.EncodeToString(b), n.Username, n.DisplayName, n.Email, string(hash))
	var u User
	err = row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.CreatedAt, &u.OffboardedAt)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return nil, ErrExists
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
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
