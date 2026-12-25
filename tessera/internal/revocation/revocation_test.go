package revocation

import (
	"context"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/dbtest"
)

func claims(jti, sub, clientID string, iat time.Time, act *tokencheck.Actor) *tokencheck.Claims {
	return &tokencheck.Claims{
		Claims:   jwt.Claims{ID: jti, Subject: sub, IssuedAt: jwt.NewNumericDate(iat)},
		ClientID: clientID, Act: act,
	}
}

func TestAgents(t *testing.T) {
	c := claims("j", "usr_alice", "agt_b", time.Now(), &tokencheck.Actor{Sub: "agt_b", Act: &tokencheck.Actor{Sub: "agt_a"}})
	got := Agents(c)
	if len(got) != 2 || got[0] != "agt_b" || got[1] != "agt_a" {
		t.Fatalf("Agents = %q", got)
	}
	if len(Agents(claims("j", "usr_alice", "devlogin", time.Now(), nil))) != 0 {
		t.Fatal("a user token involves no agents")
	}
}

func TestRevoked(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	s := NewStore(pool)
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, username, display_name, email, password_hash) VALUES
		('usr_alice', 'alice', 'Alice', 'alice@acme.com', 'x'), ('usr_bob', 'bob', 'Bob', 'bob@acme.com', 'x')`); err != nil {
		t.Fatal(err)
	}
	insertAgent := func(id string) {
		if _, err := pool.Exec(ctx, `INSERT INTO agents (id, name, sponsor, public_jwk, scope_ceiling)
			VALUES ($1, $1, 'usr_alice', '{}', '{mail:read}')`, id); err != nil {
			t.Fatal(err)
		}
	}
	insertAgent("agt_a")
	insertAgent("agt_b")
	past := time.Now().Add(-time.Minute)

	check := func(name string, c *tokencheck.Claims, want bool) {
		t.Helper()
		got, reason, err := s.Revoked(ctx, c)
		if err != nil || got != want {
			t.Fatalf("%s: revoked=%v (%s) err=%v, want %v", name, got, reason, err, want)
		}
	}
	userTok := claims("u1", "usr_alice", "devlogin", past, nil)
	agentTok := claims("a1", "agt_a", "agt_a", past, nil)
	delegated := claims("d1", "usr_alice", "agt_b", past, &tokencheck.Actor{Sub: "agt_b", Act: &tokencheck.Actor{Sub: "agt_a"}})

	check("fresh user token", userTok, false)
	check("fresh agent token", agentTok, false)
	check("fresh delegated token", delegated, false)

	if err := s.RevokeJTI(ctx, "u1", time.Now().Add(time.Minute), "test"); err != nil {
		t.Fatal(err)
	}
	check("revoked jti", userTok, true)

	// Kill switch on agent A: its own token AND any chain containing it die.
	if _, err := pool.Exec(ctx, "UPDATE agents SET tokens_revoked_at = now() WHERE id = 'agt_a'"); err != nil {
		t.Fatal(err)
	}
	check("agent token after kill switch", agentTok, true)
	check("delegated token with A deep in the chain", delegated, true)
	check("token issued after the kill switch", claims("a2", "agt_a", "agt_a", time.Now().Add(2*time.Second), nil), false)
	check("B's own token is unaffected", claims("b1", "agt_b", "agt_b", past, nil), false)

	check("agent that no longer exists", claims("x1", "agt_gone", "agt_gone", past, nil), true)
}

// Phase 1f: expired agents and offboarded users.
func TestRevokedLifecycle(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	s := NewStore(pool)
	if _, err := pool.Exec(ctx, `INSERT INTO users (id, username, display_name, email, password_hash) VALUES
		('usr_alice', 'alice', 'Alice', 'alice@acme.com', 'x'), ('usr_bob', 'bob', 'Bob', 'bob@acme.com', 'x')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO agents (id, name, sponsor, public_jwk, scope_ceiling) VALUES
		('agt_live', 'live', 'usr_bob', '{}', '{mail:read}'), ('agt_old', 'old', 'usr_bob', '{}', '{mail:read}')`); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute)
	revoked := func(c *tokencheck.Claims) bool {
		t.Helper()
		got, _, err := s.Revoked(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	aliceViaLive := claims("d1", "usr_alice", "agt_live", past, &tokencheck.Actor{Sub: "agt_live"})
	bobViaLive := claims("d2", "usr_bob", "agt_live", past, &tokencheck.Actor{Sub: "agt_live"})
	if revoked(aliceViaLive) || revoked(bobViaLive) {
		t.Fatal("fresh tokens revoked")
	}

	// An expired agent's tokens stop working.
	if _, err := pool.Exec(ctx, "UPDATE agents SET expires_at = now() - interval '1 second' WHERE id = 'agt_old'"); err != nil {
		t.Fatal(err)
	}
	if !revoked(claims("o1", "usr_alice", "agt_old", past, &tokencheck.Actor{Sub: "agt_old"})) {
		t.Fatal("token of an expired agent still active")
	}

	// Offboarding alice kills every token about her, not bob's.
	if _, err := pool.Exec(ctx, "UPDATE users SET offboarded_at = now() WHERE id = 'usr_alice'"); err != nil {
		t.Fatal(err)
	}
	if !revoked(aliceViaLive) || !revoked(claims("u1", "usr_alice", "devlogin", past, nil)) {
		t.Fatal("tokens about an offboarded user still active")
	}
	if revoked(bobViaLive) {
		t.Fatal("offboarding alice revoked bob's token")
	}
}
