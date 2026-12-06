// Package db opens Tessera's Postgres pool and applies schema migrations.
package db

import (
	"context"
	"embed"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tessera-agent-id/tessera/pkg/pgmigrate"
)

//go:embed migrations/*.sql
var migrations embed.FS

// migrationLockID is an arbitrary constant for pg_advisory_xact_lock so that
// only one Tessera replica migrates at a time.
const migrationLockID = 7_311_001

// Open connects to Postgres and verifies the connection.
func Open(ctx context.Context, url string) (*pgxpool.Pool, error) {
	return pgmigrate.Open(ctx, url)
}

// Migrate applies Tessera's pending migrations (migrations/*.sql) in one transaction.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return pgmigrate.Migrate(ctx, pool, migrations, "migrations", migrationLockID)
}
