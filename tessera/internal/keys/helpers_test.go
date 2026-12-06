package keys

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func pgxInsertWithKID(ctx context.Context, t *testing.T, pool *pgxpool.Pool, kid string, k SigningKey) error {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k.Private)
	if err != nil {
		return err
	}
	_, err = pool.Exec(ctx,
		"INSERT INTO signing_keys (kid, alg, private_der, created_at) VALUES ($1, 'ES256', $2, now() + interval '1 minute')",
		kid, der)
	return err
}
