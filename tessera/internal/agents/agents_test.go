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
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"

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

// withUsers inserts usr_alice (current) and usr_gone (offboarded).
func withUsers(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := dbtest.New(t)
	_, err := pool.Exec(context.Background(), `
		INSERT INTO users (id, username, display_name, email, password_hash, offboarded_at) VALUES
		('usr_alice', 'alice', 'Alice', 'alice@acme.com', 'x', NULL),
		('usr_bob',   'bob',   'Bob',   'bob@acme.com',   'x', NULL),
		('usr_gone',  'gone',  'Gone',  'gone@acme.com',  'x', now())`)
	if err != nil {
		t.Fatal(err)
	}
	return pool
}

func TestStore(t *testing.T) {
	s := NewStore(withUsers(t))
	ctx := context.Background()
	key := p256(t)

	a, err := s.Create(ctx, NewAgent{
		Name: " email-assistant ", Sponsor: "usr_alice",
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
		Name: "email-assistant", Sponsor: "usr_alice", PublicJWK: jwkJSON(t, &p256(t).PublicKey), ScopeCeiling: []string{"mail:read"},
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
	s := NewStore(withUsers(t))
	pub := jwkJSON(t, &p256(t).PublicKey)
	cases := map[string]NewAgent{
		"empty name":           {Name: " ", Sponsor: "usr_alice", PublicJWK: pub, ScopeCeiling: []string{"mail:read"}},
		"no sponsor":           {Name: "n", Sponsor: "", PublicJWK: pub, ScopeCeiling: []string{"mail:read"}},
		"sponsor not a user":   {Name: "n", Sponsor: "alice@acme.com", PublicJWK: pub, ScopeCeiling: []string{"mail:read"}},
		"sponsor offboarded":   {Name: "n", Sponsor: "usr_gone", PublicJWK: pub, ScopeCeiling: []string{"mail:read"}},
		"expiry in the past":   {Name: "n", Sponsor: "usr_alice", PublicJWK: pub, ScopeCeiling: []string{"mail:read"}, ExpiresAt: ptr(time.Now().Add(-time.Minute))},
		"expiry too far ahead": {Name: "n", Sponsor: "usr_alice", PublicJWK: pub, ScopeCeiling: []string{"mail:read"}, ExpiresAt: ptr(time.Now().Add(400 * 24 * time.Hour))},
		"no scopes":            {Name: "n", Sponsor: "usr_alice", PublicJWK: pub},
		"unknown scope":        {Name: "n", Sponsor: "usr_alice", PublicJWK: pub, ScopeCeiling: []string{"admin"}},
		"private key":          {Name: "n", Sponsor: "usr_alice", PublicJWK: jwkJSON(t, p256(t)), ScopeCeiling: []string{"mail:read"}},
	}
	for name, in := range cases {
		if _, err := s.Create(context.Background(), in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", name, err)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestLifecycle(t *testing.T) {
	s := NewStore(withUsers(t))
	ctx := context.Background()
	mk := func(name, sponsor string, expires *time.Time) *Agent {
		t.Helper()
		a, err := s.Create(ctx, NewAgent{Name: name, Sponsor: sponsor, PublicJWK: jwkJSON(t, &p256(t).PublicKey),
			ScopeCeiling: []string{"mail:read"}, ExpiresAt: expires})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}

	// Default expiry: 90 days.
	a := mk("a", "usr_alice", nil)
	if d := time.Until(a.ExpiresAt); d < DefaultLifetime-time.Minute || d > DefaultLifetime+time.Minute {
		t.Fatalf("default expiry %v from now", d)
	}
	if ok, why := a.Usable(time.Now()); !ok {
		t.Fatalf("fresh agent unusable: %s", why)
	}
	if ok, _ := a.Usable(a.ExpiresAt); ok {
		t.Fatal("agent usable at its expiry time")
	}

	// Only the sponsor recertifies; recertifying extends the expiry.
	until := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	if _, err := s.Recertify(ctx, a.ID, "usr_bob", until); !errors.Is(err, ErrNotSponsor) {
		t.Fatalf("recertify by someone else: %v", err)
	}
	if _, err := s.Recertify(ctx, a.ID, "usr_alice", time.Now().Add(-time.Hour)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("recertify into the past: %v", err)
	}
	r, err := s.Recertify(ctx, a.ID, "usr_alice", until)
	if err != nil || !r.ExpiresAt.Equal(until) || r.RecertifiedAt == nil {
		t.Fatalf("recertify: %v %+v", err, r)
	}

	// Offboarding: every agent the user sponsors is revoked, others aren't.
	b := mk("b", "usr_alice", nil)
	other := mk("c", "usr_bob", nil)
	ids, err := s.RevokeSponsoredBy(ctx, "usr_alice")
	if err != nil || len(ids) != 2 || !slices.Contains(ids, a.ID) || !slices.Contains(ids, b.ID) {
		t.Fatalf("revoke sponsored: %v %v", ids, err)
	}
	for _, id := range ids {
		got, _ := s.Get(ctx, id)
		if got.Status != StatusDisabled || got.TokensRevokedAt == nil {
			t.Fatalf("%s not revoked: %+v", id, got)
		}
	}
	if got, _ := s.Get(ctx, other.ID); got.Status != StatusActive {
		t.Fatal("another sponsor's agent was revoked")
	}
}

// Agents registered before sponsors existed are disabled and can't be re-enabled.
func TestAgentWithoutSponsorCannotBeEnabled(t *testing.T) {
	pool := withUsers(t)
	s := NewStore(pool)
	ctx := context.Background()
	a, err := s.Create(ctx, NewAgent{Name: "legacy", Sponsor: "usr_alice", PublicJWK: jwkJSON(t, &p256(t).PublicKey), ScopeCeiling: []string{"mail:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE agents SET status = 'disabled', sponsor = NULL WHERE id = $1", a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetStatus(ctx, a.ID, StatusActive); !errors.Is(err, ErrInvalid) {
		t.Fatalf("enable without sponsor: %v", err)
	}
	got, _ := s.Get(ctx, a.ID)
	if ok, _ := got.Usable(time.Now()); ok {
		t.Fatal("agent without sponsor is usable")
	}
}
