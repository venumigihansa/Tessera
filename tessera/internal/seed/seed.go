// Package seed creates development test data: users and pre-registered
// clients. It runs only when TESSERA_DEV_SEED=true and is idempotent.
package seed

import (
	"context"
	"fmt"

	"github.com/tessera-agent-id/tessera/tessera/internal/clients"
	"github.com/tessera-agent-id/tessera/tessera/internal/scope"
	"github.com/tessera-agent-id/tessera/tessera/internal/users"
)

// DevPassword is the password of every seeded user. Development only.
const DevPassword = "password"

// Users are the seeded test users.
var Users = []users.NewUser{
	{ID: "usr_alice", Username: "alice", DisplayName: "Alice Anderson", Email: "alice@acme.com", Password: DevPassword},
	{ID: "usr_bob", Username: "bob", DisplayName: "Bob Brown", Email: "bob@acme.com", Password: DevPassword},
}

// Clients are the pre-registered OAuth clients.
var Clients = []clients.Client{
	{
		// The command-line login tool (tessera/cmd/devlogin).
		ID: "devlogin", Name: "Tessera dev login",
		RedirectURIs:  []string{"http://127.0.0.1:9999/callback"},
		AllowedScopes: scope.Supported,
	},
	{
		// The agent's chat app (Phase 4).
		ID: "agent-app", Name: "Tessera Agent",
		RedirectURIs:  []string{"http://localhost:3000/callback"},
		AllowedScopes: scope.Supported,
	},
}

// Run creates the seed data if it is missing.
func Run(ctx context.Context, us *users.Store, cs *clients.Store) error {
	for _, u := range Users {
		if err := us.EnsureUser(ctx, u); err != nil {
			return fmt.Errorf("seed user %s: %w", u.Username, err)
		}
	}
	for _, c := range Clients {
		if err := cs.Upsert(ctx, c); err != nil {
			return fmt.Errorf("seed client %s: %w", c.ID, err)
		}
	}
	return nil
}
