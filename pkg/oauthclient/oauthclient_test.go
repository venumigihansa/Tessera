package oauthclient

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
)

const issuer = "http://tessera.test"

func TestNewPKCE(t *testing.T) {
	p, err := NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Verifier) != 43 || len(p.Challenge) != 43 {
		t.Fatalf("unexpected lengths: %d %d", len(p.Verifier), len(p.Challenge))
	}
	sum := sha256.Sum256([]byte(p.Verifier))
	if p.Challenge != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Fatal("challenge is not S256(verifier)")
	}
	q, _ := NewPKCE()
	if q.Verifier == p.Verifier {
		t.Fatal("verifiers must be random")
	}
}

func TestAuthRequestURL(t *testing.T) {
	u, err := url.Parse(AuthRequest{
		AuthorizationEndpoint: issuer + "/authorize", ClientID: "c", RedirectURI: "http://127.0.0.1:9999/callback",
		Scope: "mail:read", State: "st", CodeChallenge: "ch", Resource: "http://mail.test",
	}.URL())
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	for k, want := range map[string]string{
		"response_type": "code", "client_id": "c", "code_challenge_method": "S256",
		"code_challenge": "ch", "state": "st", "resource": "http://mail.test",
	} {
		if q.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, q.Get(k), want)
		}
	}
}

func TestParseCallback(t *testing.T) {
	tests := []struct {
		name    string
		q       url.Values
		want    string
		wantErr error
	}{
		{"ok", url.Values{"code": {"abc"}, "state": {"s1"}, "iss": {issuer}}, "abc", nil},
		// Attack suite row: mismatched iss in the login response -> the client rejects it.
		{"iss from another server (mix-up)", url.Values{"code": {"abc"}, "state": {"s1"}, "iss": {"http://evil.test"}}, "", ErrIssuerMismatch},
		{"iss missing", url.Values{"code": {"abc"}, "state": {"s1"}}, "", ErrIssuerMismatch},
		{"iss trailing slash is not equal", url.Values{"code": {"abc"}, "state": {"s1"}, "iss": {issuer + "/"}}, "", ErrIssuerMismatch},
		{"state mismatch (CSRF)", url.Values{"code": {"abc"}, "state": {"other"}, "iss": {issuer}}, "", ErrStateMismatch},
		{"state missing", url.Values{"code": {"abc"}, "iss": {issuer}}, "", ErrStateMismatch},
		{"no code", url.Values{"state": {"s1"}, "iss": {issuer}}, "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseCallback(tt.q, "s1", issuer)
			if tt.want != "" {
				if err != nil || got != tt.want {
					t.Fatalf("got %q, %v", got, err)
				}
				return
			}
			if err == nil {
				t.Fatal("want error")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("want %v, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestParseCallbackErrorResponse(t *testing.T) {
	_, err := ParseCallback(url.Values{"error": {"access_denied"}, "error_description": {"no"}, "state": {"s1"}, "iss": {issuer}}, "s1", issuer)
	var ae *AuthorizationError
	if !errors.As(err, &ae) || ae.Code != "access_denied" {
		t.Fatalf("want AuthorizationError access_denied, got %v", err)
	}
	// An error from the wrong issuer is still an issuer mismatch, checked first.
	_, err = ParseCallback(url.Values{"error": {"access_denied"}, "state": {"s1"}, "iss": {"http://evil.test"}}, "s1", issuer)
	if !errors.Is(err, ErrIssuerMismatch) {
		t.Fatalf("want ErrIssuerMismatch, got %v", err)
	}
	if !strings.Contains((&AuthorizationError{Code: "x", Description: "y"}).Error(), "x") {
		t.Fatal("error text")
	}
}
