package clientauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/tessera-agent-id/tessera/pkg/clientassertion"
	"github.com/tessera-agent-id/tessera/tessera/internal/agents"
	"github.com/tessera-agent-id/tessera/tessera/internal/dbtest"
)

const (
	issuerURL = "http://tessera.test"
	agentID   = "agt_test"
)

var testNow = time.Now()

type fakeAgents map[string]*agents.Agent

func (f fakeAgents) Get(_ context.Context, id string) (*agents.Agent, error) {
	if a, ok := f[id]; ok {
		return a, nil
	}
	return nil, agents.ErrNotFound
}

type memReplay struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (m *memReplay) MarkUsed(_ context.Context, clientID, jti string, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = map[string]bool{}
	}
	if m.seen[clientID+"|"+jti] {
		return ErrReplay
	}
	m.seen[clientID+"|"+jti] = true
	return nil
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func agentWithKey(id string, k *ecdsa.PrivateKey, st agents.Status) *agents.Agent {
	return &agents.Agent{
		ID: id, Status: st, ScopeCeiling: []string{"mail:read"}, Sponsor: "usr_alice", ExpiresAt: time.Now().Add(time.Hour),
		PublicJWK: jose.JSONWebKey{Key: &k.PublicKey, Algorithm: "ES256", Use: "sig"},
	}
}

// assertion builds a client assertion with every field overridable.
type assertion struct {
	alg      jose.SignatureAlgorithm
	key      any
	typ      string
	claims   jwt.Claims
	noExpiry bool
}

func validAssertion(key *ecdsa.PrivateKey) assertion {
	return assertion{
		alg: jose.ES256, key: key, typ: "JWT",
		claims: jwt.Claims{
			Issuer: agentID, Subject: agentID,
			Audience: jwt.Audience{issuerURL},
			IssuedAt: jwt.NewNumericDate(testNow),
			Expiry:   jwt.NewNumericDate(testNow.Add(time.Minute)),
			ID:       randomJTI(),
		},
	}
}

func randomJTI() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (a assertion) sign(t *testing.T) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(a.typ))
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: a.alg, Key: a.key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(a.claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func unsignedAssertion(t *testing.T, c jwt.Claims) string {
	t.Helper()
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]string{"alg": "none", "typ": "JWT"}) + "." + enc(c) + "."
}

func TestVerify(t *testing.T) {
	key, otherKey := ecKey(t), ecKey(t)
	disabledKey := ecKey(t)
	lookup := fakeAgents{
		agentID:        agentWithKey(agentID, key, agents.StatusActive),
		"agt_disabled": agentWithKey("agt_disabled", disabledKey, agents.StatusDisabled),
	}

	with := func(mut func(*assertion)) string {
		a := validAssertion(key)
		mut(&a)
		return a.sign(t)
	}

	tests := []struct {
		name      string
		assertion string
		wantOK    bool
	}{
		{"valid", validAssertion(key).sign(t), true},
		{"valid with token endpoint aud", with(func(a *assertion) { a.claims.Audience = jwt.Audience{issuerURL + "/token"} }), true},
		{"valid built by clientassertion package", mustNew(t, key), true},

		{"alg none", unsignedAssertion(t, validAssertion(key).claims), false},
		{"alg HS256", with(func(a *assertion) { a.alg, a.key = jose.HS256, []byte("a-shared-secret-of-sufficient-len") }), false},
		{"signed by another key", with(func(a *assertion) { a.key = otherKey }), false},
		{"typ at+jwt (access token as assertion)", with(func(a *assertion) { a.typ = "at+jwt" }), false},
		{"unknown agent", with(func(a *assertion) { a.claims.Issuer, a.claims.Subject = "agt_nobody", "agt_nobody" }), false},
		{"disabled agent", func() string {
			a := validAssertion(disabledKey)
			a.claims.Issuer, a.claims.Subject = "agt_disabled", "agt_disabled"
			return a.sign(t)
		}(), false},
		{"iss != sub", with(func(a *assertion) { a.claims.Subject = "agt_other" }), false},
		{"missing iss", with(func(a *assertion) { a.claims.Issuer = "" }), false},
		{"wrong aud", with(func(a *assertion) { a.claims.Audience = jwt.Audience{"http://mail.test"} }), false},
		{"expired", with(func(a *assertion) {
			a.claims.IssuedAt = jwt.NewNumericDate(testNow.Add(-2 * time.Minute))
			a.claims.Expiry = jwt.NewNumericDate(testNow.Add(-time.Minute))
		}), false},
		{"lifetime too long", with(func(a *assertion) { a.claims.Expiry = jwt.NewNumericDate(testNow.Add(time.Hour)) }), false},
		{"missing exp", with(func(a *assertion) { a.claims.Expiry = nil }), false},
		{"missing jti", with(func(a *assertion) { a.claims.ID = "" }), false},
		{"garbage", "a.b.c", false},
		{"empty", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := New(Config{Agents: lookup, Replay: &memReplay{}, Audiences: []string{issuerURL, issuerURL + "/token"}})
			a, err := v.Verify(context.Background(), tt.assertion)
			if tt.wantOK {
				if err != nil {
					t.Fatalf("want success, got %v", err)
				}
				if a.ID != agentID {
					t.Fatalf("got agent %q", a.ID)
				}
				return
			}
			if !errors.Is(err, ErrInvalidClient) {
				t.Fatalf("want ErrInvalidClient, got %v", err)
			}
		})
	}
}

func mustNew(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	raw, err := clientassertion.New(key, agentID, issuerURL)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerifyRejectsReplay(t *testing.T) {
	key := ecKey(t)
	v := New(Config{
		Agents:    fakeAgents{agentID: agentWithKey(agentID, key, agents.StatusActive)},
		Replay:    &memReplay{},
		Audiences: []string{issuerURL},
	})
	raw := validAssertion(key).sign(t)
	if _, err := v.Verify(context.Background(), raw); err != nil {
		t.Fatalf("first use: %v", err)
	}
	if _, err := v.Verify(context.Background(), raw); !errors.Is(err, ErrInvalidClient) {
		t.Fatalf("replay: want ErrInvalidClient, got %v", err)
	}
}

type failingLookup struct{}

func (failingLookup) Get(context.Context, string) (*agents.Agent, error) {
	return nil, errors.New("db down")
}

func TestVerifyInternalErrorIsNotInvalidClient(t *testing.T) {
	v := New(Config{Agents: failingLookup{}, Replay: &memReplay{}, Audiences: []string{issuerURL}})
	_, err := v.Verify(context.Background(), validAssertion(ecKey(t)).sign(t))
	if err == nil || errors.Is(err, ErrInvalidClient) {
		t.Fatalf("a database failure must surface as an internal error, got %v", err)
	}
}

func TestPGReplayStore(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	s := NewPGReplayStore(pool)
	exp := time.Now().Add(time.Minute)

	if err := s.MarkUsed(ctx, "agt_a", "jti-1", exp); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkUsed(ctx, "agt_a", "jti-1", exp); !errors.Is(err, ErrReplay) {
		t.Fatalf("want ErrReplay, got %v", err)
	}
	if err := s.MarkUsed(ctx, "agt_b", "jti-1", exp); err != nil {
		t.Fatalf("same jti for a different client is allowed: %v", err)
	}

	// Expired entries are pruned on the next insert.
	if err := s.MarkUsed(ctx, "agt_a", "old", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkUsed(ctx, "agt_a", "jti-2", exp); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM used_client_assertions WHERE jti = 'old'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("expired entry was not pruned")
	}
}
