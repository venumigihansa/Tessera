package agents

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/tessera-agent-id/tessera/tessera/internal/dbtest"
)

func jwkJSON(t *testing.T, key any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(jose.JSONWebKey{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestParsePublicJWK(t *testing.T) {
	good := p256(t)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)

	jwk, err := ParsePublicJWK(jwkJSON(t, &good.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if jwk.Algorithm != "ES256" || jwk.Use != "sig" || jwk.KeyID == "" {
		t.Fatalf("not normalised: %+v", jwk)
	}

	bad := map[string]json.RawMessage{
		"private key":  jwkJSON(t, good),
		"P-384":        jwkJSON(t, &p384.PublicKey),
		"RSA":          jwkJSON(t, &rsaKey.PublicKey),
		"not JSON":     json.RawMessage(`nope`),
		"empty object": json.RawMessage(`{}`),
	}
	for name, raw := range bad {
		if _, err := ParsePublicJWK(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
}

func TestStore(t *testing.T) {
	s := NewStore(dbtest.New(t))
	ctx := context.Background()
	key := p256(t)

	a, err := s.Create(ctx, NewAgent{
		Name: " email-assistant ", Owner: "alice@acme.com",
		PublicJWK:    jwkJSON(t, &key.PublicKey),
		ScopeCeiling: []string{"mail:read", "mail:draft", "mail:read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(a.ID, "agt_") || a.Name != "email-assistant" || a.Status != StatusActive {
		t.Fatalf("unexpected agent: %+v", a)
	}
	if !slices.Equal(a.ScopeCeiling, []string{"mail:read", "mail:draft"}) {
		t.Fatalf("ceiling not de-duplicated: %q", a.ScopeCeiling)
	}
	if !a.PublicKey().Equal(&key.PublicKey) {
		t.Fatal("public key did not round-trip")
	}

	got, err := s.Get(ctx, a.ID)
	if err != nil || got.ID != a.ID || !got.PublicKey().Equal(&key.PublicKey) {
		t.Fatalf("Get: %v", err)
	}

	if _, err := s.Create(ctx, NewAgent{
		Name: "email-assistant", Owner: "bob", PublicJWK: jwkJSON(t, &p256(t).PublicKey), ScopeCeiling: []string{"mail:read"},
	}); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("duplicate name: want ErrNameTaken, got %v", err)
	}

	list, err := s.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("List: %d, %v", len(list), err)
	}

	d, err := s.SetStatus(ctx, a.ID, StatusDisabled)
	if err != nil || d.Status != StatusDisabled {
		t.Fatalf("disable: %v", err)
	}
	e, err := s.SetStatus(ctx, a.ID, StatusActive)
	if err != nil || e.Status != StatusActive {
		t.Fatalf("enable: %v", err)
	}
	if _, err := s.SetStatus(ctx, "agt_missing", StatusDisabled); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: want ErrNotFound, got %v", err)
	}

	if err := s.Delete(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: want ErrNotFound, got %v", err)
	}
	if err := s.Delete(ctx, a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double delete: want ErrNotFound, got %v", err)
	}
}

func TestCreateValidation(t *testing.T) {
	s := NewStore(dbtest.New(t))
	pub := jwkJSON(t, &p256(t).PublicKey)
	cases := map[string]NewAgent{
		"empty name":    {Name: " ", Owner: "o", PublicJWK: pub, ScopeCeiling: []string{"mail:read"}},
		"empty owner":   {Name: "n", Owner: "", PublicJWK: pub, ScopeCeiling: []string{"mail:read"}},
		"no scopes":     {Name: "n", Owner: "o", PublicJWK: pub},
		"unknown scope": {Name: "n", Owner: "o", PublicJWK: pub, ScopeCeiling: []string{"admin"}},
		"private key":   {Name: "n", Owner: "o", PublicJWK: jwkJSON(t, p256(t)), ScopeCeiling: []string{"mail:read"}},
	}
	for name, in := range cases {
		if _, err := s.Create(context.Background(), in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
}
