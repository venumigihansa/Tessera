package db_test

import (
	"context"
	"testing"

	"github.com/tessera-agent-id/tessera/tessera/internal/db"
	"github.com/tessera-agent-id/tessera/tessera/internal/dbtest"
)

func TestMigrateIsIdempotent(t *testing.T) {
	pool := dbtest.New(t) // already migrated once
	ctx := context.Background()
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no migrations recorded")
	}
	if _, err := pool.Exec(ctx, "SELECT kid, alg, private_der, created_at, retired_at FROM signing_keys"); err != nil {
		t.Fatalf("signing_keys table missing: %v", err)
	}
}
