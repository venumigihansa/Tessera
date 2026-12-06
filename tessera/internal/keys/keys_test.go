package keys

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/tessera-agent-id/tessera/tessera/internal/dbtest"
)

func TestGenerateKIDIsThumbprint(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: &k.Private.PublicKey}
	tp, _ := jwk.Thumbprint(crypto.SHA256)
	if want := base64.RawURLEncoding.EncodeToString(tp); k.KID != want {
		t.Fatalf("kid = %q, want RFC 7638 thumbprint %q", k.KID, want)
	}
}

func TestJWKSHasNoPrivateMaterial(t *testing.T) {
	a, _ := Generate()
	b, _ := Generate()
	set := NewSet(a, b)

	raw, err := json.Marshal(set.JWKS())
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Keys) != 2 {
		t.Fatalf("want 2 keys, got %d", len(doc.Keys))
	}
	for _, k := range doc.Keys {
		if _, ok := k["d"]; ok {
			t.Fatal("JWKS leaks private key parameter d")
		}
		if k["kty"] != "EC" || k["crv"] != "P-256" || k["alg"] != "ES256" || k["use"] != "sig" || k["kid"] == "" {
			t.Fatalf("unexpected JWK: %v", k)
		}
	}
	if strings.Contains(string(raw), `"d"`) {
		t.Fatal("JWKS leaks private key")
	}
}

func TestLoadOrCreate(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()

	first, err := LoadOrCreate(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreate(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	if first.Active.KID != second.Active.KID {
		t.Fatal("restart must reuse the stored key, not generate a new one")
	}
	if !first.Active.Private.Equal(second.Active.Private) {
		t.Fatal("stored key did not round-trip")
	}

	// A stored row whose kid doesn't match its key must be refused.
	other, _ := Generate()
	if err := pgxInsertWithKID(ctx, t, pool, "wrong-kid", other); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreate(ctx, pool); err == nil {
		t.Fatal("want error for mismatched kid")
	}
}
