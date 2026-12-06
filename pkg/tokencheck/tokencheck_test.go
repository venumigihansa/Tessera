package tokencheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	testIssuer   = "http://tessera.test"
	testAudience = "http://mail.test"
	testKID      = "kid-1"
)

var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func mustECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// goodClaims returns a fully valid claim set; tests mutate copies of it.
func goodClaims() Claims {
	return Claims{
		Claims: jwt.Claims{
			Issuer:   testIssuer,
			Subject:  "user-alice",
			Audience: jwt.Audience{testAudience},
			Expiry:   jwt.NewNumericDate(testNow.Add(5 * time.Minute)),
			IssuedAt: jwt.NewNumericDate(testNow),
			ID:       "jti-123",
		},
		ClientID: "agent-1",
		Scope:    "mail:read mail:draft",
	}
}

// sign builds a token with full control over alg, typ and kid.
func sign(t *testing.T, alg jose.SignatureAlgorithm, key any, typ, kid string, claims any) string {
	t.Helper()
	opts := &jose.SignerOptions{}
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	if kid != "" {
		opts = opts.WithHeader("kid", kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// unsigned builds an alg=none token by hand (go-jose refuses to make one).
func unsigned(t *testing.T, claims any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return enc(map[string]string{"alg": "none", "typ": TokenType, "kid": testKID}) + "." + enc(claims) + "."
}

func newValidator(t *testing.T, pub *ecdsa.PublicKey) *Validator {
	t.Helper()
	v, err := New(Config{
		Issuer:   testIssuer,
		Audience: testAudience,
		Keys:     StaticKeys{testKID: pub},
		Now:      func() time.Time { return testNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestValidate(t *testing.T) {
	key := mustECKey(t)
	otherKey := mustECKey(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	v := newValidator(t, &key.PublicKey)

	with := func(mut func(*Claims)) Claims {
		c := goodClaims()
		mut(&c)
		return c
	}
	good := func(c Claims) string { return sign(t, Algorithm, key, TokenType, testKID, c) }

	validToken := good(goodClaims())
	parts := strings.Split(validToken, ".")
	tamperedPayload, _ := json.Marshal(with(func(c *Claims) { c.Scope = "mail:send:external" }))
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(tamperedPayload) + "." + parts[2]

	tests := []struct {
		name     string
		token    string
		required []string
		wantErr  error // nil = must succeed
	}{
		{"valid", validToken, nil, nil},
		{"valid with required scopes", validToken, []string{"mail:read", "mail:draft"}, nil},
		{"typ application/at+jwt", sign(t, Algorithm, key, "application/at+jwt", testKID, goodClaims()), nil, nil},

		// Header attacks (RFC 8725).
		{"alg none", unsigned(t, goodClaims()), nil, ErrInvalidToken},
		{"alg HS256 (key confusion)", sign(t, jose.HS256, []byte("public-key-bytes-used-as-hmac-secret!"), TokenType, testKID, goodClaims()), nil, ErrInvalidToken},
		{"alg RS256", sign(t, jose.RS256, rsaKey, TokenType, testKID, goodClaims()), nil, ErrInvalidToken},
		{"typ JWT", sign(t, Algorithm, key, "JWT", testKID, goodClaims()), nil, ErrInvalidToken},
		{"typ missing", sign(t, Algorithm, key, "", testKID, goodClaims()), nil, ErrInvalidToken},
		{"kid missing", sign(t, Algorithm, key, TokenType, "", goodClaims()), nil, ErrInvalidToken},
		{"kid unknown", sign(t, Algorithm, key, TokenType, "kid-other", goodClaims()), nil, ErrInvalidToken},

		// Signature attacks.
		{"signed by another key", sign(t, Algorithm, otherKey, TokenType, testKID, goodClaims()), nil, ErrInvalidToken},
		{"tampered payload", tampered, nil, ErrInvalidToken},
		{"garbage", "not.a.jwt", nil, ErrInvalidToken},
		{"empty", "", nil, ErrInvalidToken},
		{"oversized", strings.Repeat("a", maxTokenSize+1), nil, ErrInvalidToken},

		// Claim checks.
		{"wrong iss", good(with(func(c *Claims) { c.Issuer = "http://evil.test" })), nil, ErrInvalidToken},
		{"wrong aud", good(with(func(c *Claims) { c.Audience = jwt.Audience{"http://calendar.test"} })), nil, ErrInvalidToken},
		{"expired", good(with(func(c *Claims) { c.Expiry = jwt.NewNumericDate(testNow.Add(-time.Minute)) })), nil, ErrInvalidToken},
		{"not yet valid", good(with(func(c *Claims) { c.NotBefore = jwt.NewNumericDate(testNow.Add(time.Minute)) })), nil, ErrInvalidToken},
		{"issued in future", good(with(func(c *Claims) { c.IssuedAt = jwt.NewNumericDate(testNow.Add(time.Minute)) })), nil, ErrInvalidToken},
		{"missing iss", good(with(func(c *Claims) { c.Issuer = "" })), nil, ErrInvalidToken},
		{"missing sub", good(with(func(c *Claims) { c.Subject = "" })), nil, ErrInvalidToken},
		{"missing aud", good(with(func(c *Claims) { c.Audience = nil })), nil, ErrInvalidToken},
		{"missing exp", good(with(func(c *Claims) { c.Expiry = nil })), nil, ErrInvalidToken},
		{"missing iat", good(with(func(c *Claims) { c.IssuedAt = nil })), nil, ErrInvalidToken},
		{"missing jti", good(with(func(c *Claims) { c.ID = "" })), nil, ErrInvalidToken},
		{"missing client_id", good(with(func(c *Claims) { c.ClientID = "" })), nil, ErrInvalidToken},

		// Scope checks.
		{"missing scope", validToken, []string{"mail:send"}, ErrInsufficientScope},
		{"scope prefix is not a match", good(with(func(c *Claims) { c.Scope = "mail:send" })), []string{"mail:send:external"}, ErrInsufficientScope},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := v.Validate(context.Background(), tt.token, tt.required...)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("want success, got %v", err)
				}
				if c.Subject != "user-alice" || c.ClientID != "agent-1" {
					t.Fatalf("unexpected claims: %+v", c)
				}
				return
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("want %v, got %v", tt.wantErr, err)
			}
			if c != nil {
				t.Fatal("claims must be nil on error")
			}
		})
	}
}

func TestLeewayToleratesSmallClockSkew(t *testing.T) {
	key := mustECKey(t)
	v := newValidator(t, &key.PublicKey)
	c := goodClaims()
	c.Expiry = jwt.NewNumericDate(testNow.Add(-5 * time.Second)) // within the 10s default leeway
	if _, err := v.Validate(context.Background(), sign(t, Algorithm, key, TokenType, testKID, c)); err != nil {
		t.Fatalf("want success within leeway, got %v", err)
	}
}

func TestNewRequiresConfig(t *testing.T) {
	if _, err := New(Config{Issuer: testIssuer, Audience: testAudience}); err == nil {
		t.Fatal("want error when Keys is nil")
	}
}

func TestScopes(t *testing.T) {
	c := Claims{Scope: " mail:read  mail:send "}
	if got := c.Scopes(); len(got) != 2 || got[0] != "mail:read" || got[1] != "mail:send" {
		t.Fatalf("Scopes() = %q", got)
	}
	if !c.HasScope("mail:send") || c.HasScope("mail") {
		t.Fatal("HasScope mismatch")
	}
}
