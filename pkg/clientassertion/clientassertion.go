// Package clientassertion builds private_key_jwt client assertions
// (RFC 7523 §2.2): short-lived JWTs an agent signs with its own private key
// to prove its identity at Tessera's token endpoint.
//
// This is the agent-side half; Tessera verifies assertions in
// tessera/internal/clientauth.
package clientassertion

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// Type is the client_assertion_type form value for JWT assertions.
const Type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// Lifetime is how long an assertion is valid. Tessera rejects anything over 5 minutes.
const Lifetime = 60 * time.Second

// New returns a signed assertion for clientID, addressed to audience
// (Tessera's issuer URL). Each call has a fresh jti, so it can be used once.
func New(key *ecdsa.PrivateKey, clientID, audience string) (string, error) {
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT"),
	)
	if err != nil {
		return "", err
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	now := time.Now()
	return jwt.Signed(signer).Claims(jwt.Claims{
		Issuer:   clientID,
		Subject:  clientID,
		Audience: jwt.Audience{audience},
		IssuedAt: jwt.NewNumericDate(now),
		Expiry:   jwt.NewNumericDate(now.Add(Lifetime)),
		ID:       base64.RawURLEncoding.EncodeToString(jti),
	}).Serialize()
}
