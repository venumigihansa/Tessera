package tokencheck

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestActorChain(t *testing.T) {
	a := &Actor{Sub: "agt_b", Act: &Actor{Sub: "agt_a"}}
	if c := a.Chain(); len(c) != 2 || c[0] != "agt_b" || c[1] != "agt_a" {
		t.Fatalf("Chain = %q", c)
	}
	var none *Actor
	if none.Depth() != 0 || none.Chain() != nil {
		t.Fatal("nil actor must have depth 0")
	}
}

func TestDelegationClaims(t *testing.T) {
	key := mustECKey(t)
	sign1 := func(act *Actor) string {
		c := goodClaims()
		c.Act = act
		return sign(t, Algorithm, key, TokenType, testKID, c)
	}
	deep := &Actor{Sub: "d", Act: &Actor{Sub: "c", Act: &Actor{Sub: "b", Act: &Actor{Sub: "a"}}}}

	plain := newValidator(t, &key.PublicKey)
	requireActor, _ := New(Config{Issuer: testIssuer, Audience: testAudience, Keys: StaticKeys{testKID: &key.PublicKey},
		Now: func() time.Time { return testNow }, RequireActor: true})

	tests := []struct {
		name string
		v    *Validator
		tok  string
		ok   bool
	}{
		{"no act, plain validator", plain, sign1(nil), true},
		{"one actor", plain, sign1(&Actor{Sub: "agt_a"}), true},
		{"depth 3", plain, sign1(deep.Act), true},
		{"depth 4 rejected", plain, sign1(deep), false},
		{"actor without sub", plain, sign1(&Actor{Sub: "agt_a", Act: &Actor{}}), false},
		// Attack table: an agent uses the user's token directly -> missing act -> 401.
		{"RequireActor: user's own token rejected", requireActor, sign1(nil), false},
		{"RequireActor: delegated token accepted", requireActor, sign1(&Actor{Sub: "agt_a"}), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := tt.v.Validate(context.Background(), tt.tok)
			if tt.ok && err != nil {
				t.Fatalf("want ok, got %v", err)
			}
			if !tt.ok && !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("want ErrInvalidToken, got %v", err)
			}
			if tt.ok && c.Act != nil && c.Act.Sub == "" {
				t.Fatal("act not decoded")
			}
		})
	}
}

type fakeRevocation struct {
	active bool
	err    error
}

func (f fakeRevocation) Active(context.Context, string, string) (bool, error) { return f.active, f.err }

func TestRevocationCheck(t *testing.T) {
	key := mustECKey(t)
	tok := sign(t, Algorithm, key, TokenType, testKID, goodClaims())
	mk := func(r RevocationChecker) *Validator {
		v, _ := New(Config{Issuer: testIssuer, Audience: testAudience, Keys: StaticKeys{testKID: &key.PublicKey},
			Now: func() time.Time { return testNow }, Revocation: r})
		return v
	}
	if _, err := mk(fakeRevocation{active: true}).Validate(context.Background(), tok); err != nil {
		t.Fatal(err)
	}
	if _, err := mk(fakeRevocation{active: false}).Validate(context.Background(), tok); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("revoked: want ErrInvalidToken, got %v", err)
	}
	// Fail closed: if revocation status is unknown, the token is not accepted.
	if _, err := mk(fakeRevocation{err: errors.New("down")}).Validate(context.Background(), tok); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable: want ErrUnavailable, got %v", err)
	}
	// Revocation outranks a scope problem: a revoked token is 401, not 403.
	if _, err := mk(fakeRevocation{active: false}).Validate(context.Background(), tok, "mail:send"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("want ErrInvalidToken before scope check, got %v", err)
	}
}

func TestIntrospectionClient(t *testing.T) {
	var calls atomic.Int32
	var active atomic.Bool
	active.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer rs-secret" || r.PostFormValue("token") != "raw-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"active": active.Load()})
	}))
	defer srv.Close()

	in := &Introspection{URL: srv.URL, Token: "rs-secret", CacheTTL: 100 * time.Millisecond}
	ctx := context.Background()
	for range 3 {
		if ok, err := in.Active(ctx, "raw-token", "jti-1"); !ok || err != nil {
			t.Fatalf("active: %v %v", ok, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("active answers must be cached, calls=%d", calls.Load())
	}

	active.Store(false) // revoked at the issuer
	time.Sleep(150 * time.Millisecond)
	if ok, _ := in.Active(ctx, "raw-token", "jti-1"); ok {
		t.Fatal("revocation not noticed after the cache expired")
	}

	bad := &Introspection{URL: srv.URL, Token: "wrong"}
	if _, err := bad.Active(ctx, "raw-token", "jti-2"); err == nil {
		t.Fatal("a failed introspection must be an error (fail closed), not 'active'")
	}
}
