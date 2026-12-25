// Package oauthclient is the client side of the authorization code flow:
// PKCE, building the authorize URL, checking the callback (including the
// RFC 9207 iss check) and exchanging the code. The dev login tool uses it
// now; the agent app reuses it in Phase 4.
package oauthclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

var (
	// ErrIssuerMismatch: the response came from a different authorization
	// server than the one we sent the user to (a "mix-up" attack, RFC 9207).
	ErrIssuerMismatch = errors.New("iss in the authorization response does not match the expected issuer")
	// ErrStateMismatch: the response doesn't belong to a request we made (CSRF).
	ErrStateMismatch = errors.New("state in the authorization response does not match")
)

// PKCE is a code verifier and its S256 challenge (RFC 7636).
type PKCE struct {
	Verifier  string // kept secret by the client until the token request
	Challenge string // sent in the authorize request
}

// NewPKCE generates a fresh verifier (256 random bits) and its S256 challenge.
func NewPKCE() (PKCE, error) {
	v, err := randomString()
	if err != nil {
		return PKCE{}, err
	}
	sum := sha256.Sum256([]byte(v))
	return PKCE{Verifier: v, Challenge: base64.RawURLEncoding.EncodeToString(sum[:])}, nil
}

// NewState returns a random state value.
func NewState() (string, error) { return randomString() }

func randomString() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// AuthRequest holds the parameters of an authorization request.
type AuthRequest struct {
	AuthorizationEndpoint string
	ClientID              string
	RedirectURI           string
	Scope                 string
	State                 string
	CodeChallenge         string
	Resource              string // optional (RFC 8707)
	Prompt                string // optional; "consent" always shows the consent screen
}

// URL returns the authorization URL to send the user's browser to.
func (a AuthRequest) URL() string {
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {a.ClientID},
		"redirect_uri":          {a.RedirectURI},
		"scope":                 {a.Scope},
		"state":                 {a.State},
		"code_challenge":        {a.CodeChallenge},
		"code_challenge_method": {"S256"},
	}
	if a.Resource != "" {
		q.Set("resource", a.Resource)
	}
	if a.Prompt != "" {
		q.Set("prompt", a.Prompt)
	}
	sep := "?"
	if strings.Contains(a.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return a.AuthorizationEndpoint + sep + q.Encode()
}

// AuthorizationError is an error the server sent back to the redirect URI.
type AuthorizationError struct {
	Code, Description string
}

func (e *AuthorizationError) Error() string {
	return fmt.Sprintf("authorization failed: %s: %s", e.Code, e.Description)
}

// ParseCallback checks the query of the redirect back to the client and
// returns the authorization code. The iss check comes first: a response from
// the wrong server must be rejected before anything else in it is trusted.
func ParseCallback(q url.Values, wantState, wantIssuer string) (string, error) {
	// The server advertises authorization_response_iss_parameter_supported,
	// so iss must be present and must match exactly (RFC 9207 §2.4).
	if q.Get("iss") != wantIssuer {
		return "", ErrIssuerMismatch
	}
	if wantState == "" || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(wantState)) != 1 {
		return "", ErrStateMismatch
	}
	if e := q.Get("error"); e != "" {
		return "", &AuthorizationError{Code: e, Description: q.Get("error_description")}
	}
	code := q.Get("code")
	if code == "" {
		return "", errors.New("authorization response has no code")
	}
	return code, nil
}

// TokenResponse is a successful token endpoint response.
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
}

// TokenError is an error response from the token endpoint.
type TokenError struct {
	Status      int
	Code        string `json:"error"`
	Description string `json:"error_description"`
}

func (e *TokenError) Error() string {
	return fmt.Sprintf("token request failed (%d): %s: %s", e.Status, e.Code, e.Description)
}

// ExchangeCode redeems an authorization code at the token endpoint.
func ExchangeCode(ctx context.Context, hc *http.Client, tokenEndpoint, clientID, redirectURI, code, verifier, resource string) (*TokenResponse, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"redirect_uri":  {redirectURI},
		"code":          {code},
		"code_verifier": {verifier},
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	return PostToken(ctx, hc, tokenEndpoint, form)
}

const (
	// AssertionType marks a private_key_jwt client assertion (RFC 7523).
	AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	// GrantTypeTokenExchange is the RFC 8693 grant.
	GrantTypeTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	// TokenTypeAccessToken is the RFC 8693 token type of an access token.
	TokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"
)

// ClientCredentials logs a client in with a private_key_jwt assertion.
func ClientCredentials(ctx context.Context, hc *http.Client, tokenEndpoint, assertion, scope string) (*TokenResponse, error) {
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {AssertionType},
		"client_assertion":      {assertion},
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	return PostToken(ctx, hc, tokenEndpoint, form)
}

// ExchangeToken trades a user's token (subject) plus the agent's own token
// (actor) for a token for resource (RFC 8693). An empty scope asks for
// everything the user consented to that the agent may hold.
func ExchangeToken(ctx context.Context, hc *http.Client, tokenEndpoint, subjectToken, actorToken, resource, scope string) (*TokenResponse, error) {
	form := url.Values{
		"grant_type":         {GrantTypeTokenExchange},
		"subject_token":      {subjectToken},
		"subject_token_type": {TokenTypeAccessToken},
		"actor_token":        {actorToken},
		"actor_token_type":   {TokenTypeAccessToken},
		"resource":           {resource},
	}
	if scope != "" {
		form.Set("scope", scope)
	}
	return PostToken(ctx, hc, tokenEndpoint, form)
}

// PostToken sends a form to the token endpoint and decodes the response.
func PostToken(ctx context.Context, hc *http.Client, tokenEndpoint string, form url.Values) (*TokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		te := &TokenError{Status: resp.StatusCode}
		_ = json.Unmarshal(body, te)
		return nil, te
	}
	var tr TokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, err
	}
	return &tr, nil
}
