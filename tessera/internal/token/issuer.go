// Package token mints Tessera's RFC 9068 JWT access tokens.
package token

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/keys"
)

// DefaultTTL is the lifetime of an access token.
const DefaultTTL = 5 * time.Minute

// Request describes the token to mint.
type Request struct {
	Subject  string   // sub: the user or agent the token is about
	Audience string   // aud: the one resource server this token is for (RFC 8707)
	ClientID string   // client_id: the client/agent that requested it
	Scopes   []string // scope: granted permissions
	TTL      time.Duration
	// Act is the delegation chain for delegated tokens (RFC 8693 §4.1).
	Act *tokencheck.Actor
	// NotAfter caps exp, so a delegated token never outlives the token it came from.
	NotAfter time.Time
}

// Issuer signs access tokens with Tessera's active key.
type Issuer struct {
	issuer string
	signer jose.Signer
	now    func() time.Time
}

// NewIssuer returns an Issuer that sets iss to issuer and signs with key.
func NewIssuer(issuer string, key keys.SigningKey) (*Issuer, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: tokencheck.Algorithm, Key: key.Private},
		(&jose.SignerOptions{}).
			WithType(tokencheck.TokenType).
			WithHeader("kid", key.KID),
	)
	if err != nil {
		return nil, err
	}
	return &Issuer{issuer: issuer, signer: signer, now: time.Now}, nil
}

// Issue mints a signed token and returns it with the claims it contains.
func (i *Issuer) Issue(req Request) (string, *tokencheck.Claims, error) {
	if req.Subject == "" || req.Audience == "" || req.ClientID == "" {
		return "", nil, errors.New("token: Subject, Audience and ClientID are required")
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	jti, err := newJTI()
	if err != nil {
		return "", nil, err
	}

	now := i.now()
	exp := now.Add(ttl)
	if !req.NotAfter.IsZero() && req.NotAfter.Before(exp) {
		exp = req.NotAfter
	}
	if !exp.After(now) {
		return "", nil, errors.New("token: NotAfter is in the past")
	}
	c := &tokencheck.Claims{
		Claims: jwt.Claims{
			Issuer:   i.issuer,
			Subject:  req.Subject,
			Audience: jwt.Audience{req.Audience},
			IssuedAt: jwt.NewNumericDate(now),
			Expiry:   jwt.NewNumericDate(exp),
			ID:       jti,
		},
		ClientID: req.ClientID,
		Scope:    strings.Join(req.Scopes, " "),
		Act:      req.Act,
	}
	raw, err := jwt.Signed(i.signer).Claims(c).Serialize()
	if err != nil {
		return "", nil, err
	}
	return raw, c, nil
}

// newJTI returns a 128-bit random token ID.
func newJTI() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
