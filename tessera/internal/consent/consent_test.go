package consent_test

import (
	"context"
	"slices"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/tessera-agent-id/tessera/tessera/internal/clients"
	"github.com/tessera-agent-id/tessera/tessera/internal/consent"
	"github.com/tessera-agent-id/tessera/tessera/internal/dbtest"
	"github.com/tessera-agent-id/tessera/tessera/internal/seed"
	"github.com/tessera-agent-id/tessera/tessera/internal/users"
)

func TestGrantAccumulates(t *testing.T) {
	users.HashCost = bcrypt.MinCost
	pool := dbtest.New(t)
	ctx := context.Background()
	if err := seed.Run(ctx, users.NewStore(pool), clients.NewStore(pool)); err != nil {
		t.Fatal(err)
	}
	s := consent.NewStore(pool)

	if got, _ := s.Get(ctx, "usr_alice", "devlogin"); len(got) != 0 {
		t.Fatalf("no consent yet, got %q", got)
	}
	if _, err := s.Grant(ctx, "usr_alice", "devlogin", []string{"mail:read"}); err != nil {
		t.Fatal(err)
	}
	total, err := s.Grant(ctx, "usr_alice", "devlogin", []string{"mail:send", "mail:read"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(total, []string{"mail:read", "mail:send"}) {
		t.Fatalf("total = %q", total)
	}
	if got, _ := s.Get(ctx, "usr_bob", "devlogin"); len(got) != 0 {
		t.Fatal("consent leaked to another user")
	}
	if got, _ := s.Get(ctx, "usr_alice", "agent-app"); len(got) != 0 {
		t.Fatal("consent leaked to another client")
	}
}
