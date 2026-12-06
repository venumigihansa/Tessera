package token

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/keys"
)

const issuerURL = "http://tessera.test"

func setup(t *testing.T) (*Issuer, *keys.Set) {
	t.Helper()
	k, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	set := keys.NewSet(k)
	iss, err := NewIssuer(issuerURL, set.Active)
	if err != nil {
		t.Fatal(err)
	}
	return iss, set
}

func validator(t *testing.T, set *keys.Set, aud string) *tokencheck.Validator {
	t.Helper()
	v, err := tokencheck.New(tokencheck.Config{Issuer: issuerURL, Audience: aud, Keys: set.PublicKeys()})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Phase 1a "done when": a token Tessera issues passes tokencheck.
func TestIssuedTokenPassesTokencheck(t *testing.T) {
	iss, set := setup(t)
	raw, issued, err := iss.Issue(Request{
		Subject:  "user-alice",
		Audience: "http://mail.test",
		ClientID: "agent-1",
		Scopes:   []string{"mail:read", "mail:draft"},
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := validator(t, set, "http://mail.test").Validate(context.Background(), raw, "mail:read")
	if err != nil {
		t.Fatalf("issued token rejected: %v", err)
	}
	if got.Subject != "user-alice" || got.ClientID != "agent-1" || got.Scope != "mail:read mail:draft" ||
		got.ID != issued.ID || got.Issuer != issuerURL {
		t.Fatalf("claims mismatch: %+v", got)
	}
	if ttl := got.Expiry.Time().Sub(got.IssuedAt.Time()); ttl != DefaultTTL {
		t.Fatalf("ttl = %v, want %v", ttl, DefaultTTL)
	}
}

func TestIssuedTokenIsAudienceBound(t *testing.T) {
	iss, set := setup(t)
	raw, _, err := iss.Issue(Request{Subject: "u", Audience: "http://calendar.test", ClientID: "c"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = validator(t, set, "http://mail.test").Validate(context.Background(), raw)
	if !errors.Is(err, tokencheck.ErrInvalidToken) {
		t.Fatalf("calendar token on mail: want ErrInvalidToken, got %v", err)
	}
}

func TestIssuedTokenExpires(t *testing.T) {
	iss, set := setup(t)
	iss.now = func() time.Time { return time.Now().Add(-10 * time.Minute) }
	raw, _, err := iss.Issue(Request{Subject: "u", Audience: "http://mail.test", ClientID: "c"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validator(t, set, "http://mail.test").Validate(context.Background(), raw); !errors.Is(err, tokencheck.ErrInvalidToken) {
		t.Fatalf("want expired token rejected, got %v", err)
	}
}

func TestJTIIsUnique(t *testing.T) {
	iss, _ := setup(t)
	seen := map[string]bool{}
	for range 100 {
		_, c, err := iss.Issue(Request{Subject: "u", Audience: "a", ClientID: "c"})
		if err != nil {
			t.Fatal(err)
		}
		if seen[c.ID] {
			t.Fatal("duplicate jti")
		}
		seen[c.ID] = true
	}
}

func TestIssueRequiresFields(t *testing.T) {
	iss, _ := setup(t)
	for _, r := range []Request{
		{Audience: "a", ClientID: "c"},
		{Subject: "s", ClientID: "c"},
		{Subject: "s", Audience: "a"},
	} {
		if _, _, err := iss.Issue(r); err == nil {
			t.Fatalf("want error for %+v", r)
		}
	}
}

func TestDelegatedTokenFields(t *testing.T) {
	iss, set := setup(t)
	notAfter := time.Now().Add(90 * time.Second)
	raw, _, err := iss.Issue(Request{
		Subject: "usr_alice", Audience: "http://mail.test", ClientID: "agt_b", Scopes: []string{"mail:read"},
		Act:      &tokencheck.Actor{Sub: "agt_b", Act: &tokencheck.Actor{Sub: "agt_a"}},
		NotAfter: notAfter,
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := validator(t, set, "http://mail.test").Validate(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Act.Chain(); len(got) != 2 || got[0] != "agt_b" || got[1] != "agt_a" {
		t.Fatalf("act chain = %q", got)
	}
	if c.Expiry.Time().After(notAfter) {
		t.Fatal("exp must be capped by NotAfter")
	}
	if _, _, err := iss.Issue(Request{Subject: "u", Audience: "a", ClientID: "c", NotAfter: time.Now().Add(-time.Second)}); err == nil {
		t.Fatal("NotAfter in the past must fail")
	}
}
