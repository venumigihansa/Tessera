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
	insertAgent := func(id string) {
		if _, err := pool.Exec(ctx, `INSERT INTO agents (id, name, owner, public_jwk, scope_ceiling)
			VALUES ($1, $1, 'o', '{}', '{mail:read}')`, id); err != nil {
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
