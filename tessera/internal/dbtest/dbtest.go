// Package dbtest gives Tessera tests an isolated, migrated Postgres schema.
//
// Tests using it are skipped unless TEST_DATABASE_URL is set
// (`make test-all` sets it to the Compose Postgres).
package dbtest

import (
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tessera-agent-id/tessera/pkg/pgtest"
	"github.com/tessera-agent-id/tessera/tessera/internal/db"
)

// New returns a pool whose search_path is a fresh schema with all Tessera
// migrations applied. The schema is dropped when the test ends.
func New(t *testing.T) *pgxpool.Pool {
	t.Helper()
	return pgtest.New(t, db.Migrate)
}
