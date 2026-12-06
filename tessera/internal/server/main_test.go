package server

import (
	"os"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/tessera-agent-id/tessera/tessera/internal/users"
)

func TestMain(m *testing.M) {
	users.HashCost = bcrypt.MinCost // fast seeding; production keeps the default cost
	os.Exit(m.Run())
}
