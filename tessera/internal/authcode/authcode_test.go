package authcode_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/tessera-agent-id/tessera/tessera/internal/authcode"
	"github.com/tessera-agent-id/tessera/tessera/internal/clients"
	"github.com/tessera-agent-id/tessera/tessera/internal/dbtest"
	"github.com/tessera-agent-id/tessera/tessera/internal/seed"
	"github.com/tessera-agent-id/tessera/tessera/internal/users"
)

func challengeFor(v string) string {
	s := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

func TestVerifyPKCE(t *testing.T) {
	v := strings.Repeat("a", 43)
	ch := challengeFor(v)
	if !authcode.ValidChallenge(ch) || !authcode.VerifyPKCE(v, ch) {
		t.Fatal("valid verifier rejected")
	}
	for name, verifier := range map[string]string{
		"wrong verifier":             strings.Repeat("b", 43),
		"too short (42)":             strings.Repeat("a", 42),
		"too long (129)":             strings.Repeat("a", 129),
		"illegal characters":         strings.Repeat("a", 42) + "/",
		"plain: verifier==challenge": ch,
	} {
		if authcode.VerifyPKCE(verifier, ch) {
			t.Errorf("%s: accepted", name)
		}
	}
	if authcode.ValidChallenge("short") || authcode.ValidChallenge(ch+"x") {
		t.Fatal("malformed challenge accepted")
	}
}

func newStore(t *testing.T) *authcode.Store {
	t.Helper()
	users.HashCost = bcrypt.MinCost
	pool := dbtest.New(t)
	if err := seed.Run(context.Background(), users.NewStore(pool), clients.NewStore(pool)); err != nil {
		t.Fatal(err)
	}
	return authcode.NewStore(pool)
}

func sample() authcode.Code {
	return authcode.Code{
		ClientID: "devlogin", UserID: "usr_alice", RedirectURI: "http://127.0.0.1:9999/callback",
		Scopes: []string{"mail:read"}, Resource: "http://mail.test", CodeChallenge: challengeFor(strings.Repeat("a", 43)),
	}
}

func TestRedeemOnce(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	raw, err := s.Create(ctx, sample())
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Redeem(ctx, raw)
	if err != nil || c.UserID != "usr_alice" || c.Resource != "http://mail.test" {
		t.Fatalf("first redeem: %+v %v", c, err)
	}
	if err := s.SetIssuedJTI(ctx, raw, "jti-1"); err != nil {
		t.Fatal(err)
	}
	c, err = s.Redeem(ctx, raw)
	if !errors.Is(err, authcode.ErrReused) || c.IssuedJTI != "jti-1" {
		t.Fatalf("second redeem: want ErrReused with first jti, got %+v %v", c, err)
	}
	if _, err := s.Redeem(ctx, "never-issued"); !errors.Is(err, authcode.ErrInvalid) {
		t.Fatalf("unknown code: %v", err)
	}
}

// Two requests racing with the same code: exactly one may win.
func TestRedeemConcurrent(t *testing.T) {
	s := newStore(t)
	raw, err := s.Create(context.Background(), sample())
	if err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Redeem(context.Background(), raw); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := wins.Load(); n != 1 {
		t.Fatalf("%d concurrent redemptions succeeded, want exactly 1", n)
	}
}

func TestExpiredCode(t *testing.T) {
	pool := dbtest.New(t)
	users.HashCost = bcrypt.MinCost
	if err := seed.Run(context.Background(), users.NewStore(pool), clients.NewStore(pool)); err != nil {
		t.Fatal(err)
	}
	s := authcode.NewStore(pool)
	raw, err := s.Create(context.Background(), sample())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(context.Background(), "UPDATE auth_codes SET expires_at = now() - interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Redeem(context.Background(), raw); !errors.Is(err, authcode.ErrInvalid) {
		t.Fatalf("expired code: want ErrInvalid, got %v", err)
	}
}
