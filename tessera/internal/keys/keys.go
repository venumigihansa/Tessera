// Package keys manages Tessera's ES256 signing keys: generating them,
// persisting them in Postgres, and exposing the public half as a JWKS.
package keys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

// keyLockID serialises first-boot key creation across Tessera replicas.
const keyLockID = 7_311_002

// SigningKey is an ES256 private key plus its key ID.
type SigningKey struct {
	KID     string
	Private *ecdsa.PrivateKey
}

// Set is the active signing key plus every public key that should still be
// published (the active one and any not-yet-retired older ones).
type Set struct {
	Active    SigningKey
	published []SigningKey
}

// NewSet builds a Set. active is always published; others are published too.
func NewSet(active SigningKey, others ...SigningKey) *Set {
	return &Set{Active: active, published: append([]SigningKey{active}, others...)}
}

// JWKS returns the public keys for /.well-known/jwks.json. It never contains
// private key material.
func (s *Set) JWKS() jose.JSONWebKeySet {
	out := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(s.published))}
	for _, k := range s.published {
		out.Keys = append(out.Keys, jose.JSONWebKey{
			Key:       &k.Private.PublicKey,
			KeyID:     k.KID,
			Algorithm: string(tokencheck.Algorithm),
			Use:       "sig",
		})
	}
	return out
}

// PublicKeys returns the published keys as a tokencheck.KeySource, so Tessera
// can validate its own tokens without an HTTP round-trip.
func (s *Set) PublicKeys() tokencheck.StaticKeys {
	out := make(tokencheck.StaticKeys, len(s.published))
	for _, k := range s.published {
		out[k.KID] = &k.Private.PublicKey
	}
	return out
}

// Generate creates a new P-256 key whose kid is its RFC 7638 thumbprint.
func Generate() (SigningKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return SigningKey{}, err
	}
	kid, err := thumbprint(&priv.PublicKey)
	if err != nil {
		return SigningKey{}, err
	}
	return SigningKey{KID: kid, Private: priv}, nil
}

func thumbprint(pub *ecdsa.PublicKey) (string, error) {
	jwk := jose.JSONWebKey{Key: pub}
	tp, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

// LoadOrCreate loads all unretired keys from the database, generating and
// storing a first key if there are none. The newest key becomes Active.
func LoadOrCreate(ctx context.Context, pool *pgxpool.Pool) (*Set, error) {
	var set *Set
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", keyLockID); err != nil {
			return err
		}
		ks, err := load(ctx, tx)
		if err != nil {
			return err
		}
		if len(ks) == 0 {
			k, err := Generate()
			if err != nil {
				return err
			}
			if err := insert(ctx, tx, k); err != nil {
				return err
			}
			ks = []SigningKey{k}
		}
		set = NewSet(ks[0], ks[1:]...)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("signing keys: %w", err)
	}
	return set, nil
}

// load returns unretired keys, newest first.
func load(ctx context.Context, tx pgx.Tx) ([]SigningKey, error) {
	rows, err := tx.Query(ctx, `SELECT kid, private_der FROM signing_keys
		WHERE retired_at IS NULL ORDER BY created_at DESC, kid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SigningKey
	for rows.Next() {
		var kid string
		var der []byte
		if err := rows.Scan(&kid, &der); err != nil {
			return nil, err
		}
		parsed, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return nil, fmt.Errorf("parse key %s: %w", kid, err)
		}
		priv, ok := parsed.(*ecdsa.PrivateKey)
		if !ok || priv.Curve != elliptic.P256() {
			return nil, fmt.Errorf("key %s is not an ECDSA P-256 key", kid)
		}
		if tp, err := thumbprint(&priv.PublicKey); err != nil || tp != kid {
			return nil, errors.New("key " + kid + " does not match its stored kid")
		}
		out = append(out, SigningKey{KID: kid, Private: priv})
	}
	return out, rows.Err()
}

func insert(ctx context.Context, tx pgx.Tx, k SigningKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(k.Private)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx,
		"INSERT INTO signing_keys (kid, alg, private_der) VALUES ($1, $2, $3)",
		k.KID, string(tokencheck.Algorithm), der)
	return err
}
