package users

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/tessera-agent-id/tessera/tessera/internal/dbtest"
)

func TestAuthenticate(t *testing.T) {
	HashCost = bcrypt.MinCost
	s := NewStore(dbtest.New(t))
	ctx := context.Background()
	if err := s.EnsureUser(ctx, NewUser{ID: "usr_x", Username: "x", DisplayName: "X", Email: "x@acme.com", Password: "secret"}); err != nil {
		t.Fatal(err)
	}
	// EnsureUser is idempotent and never overwrites.
	if err := s.EnsureUser(ctx, NewUser{ID: "usr_x", Username: "x", DisplayName: "X", Email: "x@acme.com", Password: "changed"}); err != nil {
		t.Fatal(err)
	}

	u, err := s.Authenticate(ctx, "x", "secret")
	if err != nil || u.ID != "usr_x" {
		t.Fatalf("good login: %v", err)
	}
	if _, err := s.Authenticate(ctx, "x", "changed"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("seed must not overwrite an existing password")
	}
	if _, err := s.Authenticate(ctx, "x", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := s.Authenticate(ctx, "nobody", "secret"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("unknown user: %v", err)
	}
	var stored string
	_ = s.pool.QueryRow(ctx, "SELECT password_hash FROM users WHERE id = 'usr_x'").Scan(&stored)
	if stored == "secret" || len(stored) < 50 {
		t.Fatal("password must be stored as a bcrypt hash")
	}
}
