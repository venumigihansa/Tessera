package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/token"
)

func getJSON(t *testing.T, h http.Handler, path string, v any) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d", path, rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("GET %s: content-type %q", path, ct)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return rec
}

func TestMetadata(t *testing.T) {
	var m map[string]any
	getJSON(t, newTestServer(fakeDB{}), "/.well-known/oauth-authorization-server", &m)

	if m["issuer"] != testIssuer {
		t.Fatalf("issuer = %v", m["issuer"])
	}
	if m["jwks_uri"] != testIssuer+"/.well-known/jwks.json" {
		t.Fatalf("jwks_uri = %v", m["jwks_uri"])
	}
	for _, flag := range []string{"authorization_response_iss_parameter_supported", "client_id_metadata_document_supported"} {
		if m[flag] != true {
			t.Fatalf("%s = %v, want true", flag, m[flag])
		}
	}

	has := func(field, want string) bool {
		list, _ := m[field].([]any)
		return slices.Contains(list, any(want))
	}
	if !has("grant_types_supported", GrantTypeTokenExchange) {
		t.Fatal("token-exchange grant not advertised")
	}
	if !has("code_challenge_methods_supported", "S256") || has("code_challenge_methods_supported", "plain") {
		t.Fatal("PKCE must be S256 only")
	}
	if has("response_types_supported", "token") || has("grant_types_supported", "password") {
		t.Fatal("implicit and password grants must not be advertised (RFC 9700)")
	}
}

// End to end: Tessera issues a token, a resource server fetches the JWKS
// over HTTP (as the MCP servers will) and tokencheck accepts the token.
func TestIssuedTokenValidatesViaPublishedJWKS(t *testing.T) {
	s := newTestServer(fakeDB{})
	ts := httptest.NewServer(s)
	defer ts.Close()

	var meta Metadata
	getJSON(t, s, "/.well-known/oauth-authorization-server", &meta)

	iss, err := token.NewIssuer(testIssuer, s.keys.Active)
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := iss.Issue(token.Request{
		Subject: "user-alice", Audience: "http://mail.test", ClientID: "agent-1", Scopes: []string{"mail:read"},
	})
	if err != nil {
		t.Fatal(err)
	}

	v, err := tokencheck.New(tokencheck.Config{
		Issuer:   meta.Issuer,
		Audience: "http://mail.test",
		Keys:     tokencheck.NewRemoteJWKS(ts.URL + "/.well-known/jwks.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Validate(context.Background(), raw, "mail:read"); err != nil {
		t.Fatalf("token rejected via JWKS: %v", err)
	}
	if _, err := v.Validate(context.Background(), raw, "mail:send"); !errors.Is(err, tokencheck.ErrInsufficientScope) {
		t.Fatalf("want ErrInsufficientScope, got %v", err)
	}
}
