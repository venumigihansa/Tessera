//go:build attacks

package attacks

// Attack suite, Phase 1b: agent registry and agent login.
// Runs against a live stack:  make up && make attacks

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/tessera-agent-id/tessera/pkg/clientassertion"
)

func baseURL() string {
	if v := os.Getenv("TESSERA_URL"); v != "" {
		return v
	}
	return "http://localhost:8080"
}

func adminToken(t *testing.T) string {
	t.Helper()
	v := os.Getenv("TESSERA_ADMIN_TOKEN")
	if v == "" {
		t.Fatal("TESSERA_ADMIN_TOKEN must be set")
	}
	return v
}

type agent struct {
	id  string
	key *ecdsa.PrivateKey
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func admin(t *testing.T, method, path string, body any) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, baseURL()+path, r)
	req.Header.Set("Authorization", "Bearer "+adminToken(t))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// register creates an agent for this test and deletes it afterwards.
func register(t *testing.T, ceiling ...string) agent {
	t.Helper()
	key := newKey(t)
	resp := admin(t, http.MethodPost, "/admin/agents", map[string]any{
		"name": "attack-" + randHex(6), "owner": "attack-suite",
		"public_jwk": jose.JSONWebKey{Key: &key.PublicKey}, "scope_ceiling": ceiling,
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("register: %s %s", resp.Status, b)
	}
	var a struct{ ID string }
	_ = json.NewDecoder(resp.Body).Decode(&a)
	t.Cleanup(func() { admin(t, http.MethodDelete, "/admin/agents/"+a.ID, nil).Body.Close() })
	return agent{id: a.ID, key: key}
}

// craft signs an assertion with full control, for building malicious ones.
func craft(t *testing.T, alg jose.SignatureAlgorithm, key any, typ string, c jwt.Claims) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func claimsFor(id string) jwt.Claims {
	now := time.Now()
	return jwt.Claims{
		Issuer: id, Subject: id, Audience: jwt.Audience{baseURL()},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute)), ID: randHex(12),
	}
}

func good(t *testing.T, a agent) string {
	t.Helper()
	raw, err := clientassertion.New(a.key, a.id, baseURL())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type result struct {
	status int
	err    string
}

func login(t *testing.T, assertion string, extra url.Values) result {
	t.Helper()
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {clientassertion.Type},
		"client_assertion":      {assertion},
	}
	for k, v := range extra {
		form[k] = v
	}
	resp, err := http.PostForm(baseURL()+"/token", form)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body struct {
		Error       string `json:"error"`
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if resp.StatusCode != http.StatusOK && body.AccessToken != "" {
		t.Fatal("error response leaked an access token")
	}
	return result{resp.StatusCode, body.Error}
}

func expect(t *testing.T, got result, status int, errCode string) {
	t.Helper()
	if got.status != status || got.err != errCode {
		t.Fatalf("ATTACK SUCCEEDED or wrong rejection: got %d %q, want %d %q", got.status, got.err, status, errCode)
	}
}

// Sanity check: the legitimate path works, so the rejections below mean something.
func TestBaseline_RegisteredAgentGetsToken(t *testing.T) {
	a := register(t, "mail:read")
	expect(t, login(t, good(t, a), nil), 200, "")
}

func TestAttack_UnregisteredAgent(t *testing.T) {
	stranger := agent{id: "agt_" + randHex(12), key: newKey(t)}
	expect(t, login(t, good(t, stranger), nil), 401, "invalid_client")
}

func TestAttack_DisabledAgent(t *testing.T) {
	a := register(t, "mail:read")
	admin(t, http.MethodPost, "/admin/agents/"+a.id+"/disable", nil).Body.Close()
	expect(t, login(t, good(t, a), nil), 401, "invalid_client")
}

func TestAttack_DeletedAgent(t *testing.T) {
	a := register(t, "mail:read")
	admin(t, http.MethodDelete, "/admin/agents/"+a.id, nil).Body.Close()
	expect(t, login(t, good(t, a), nil), 401, "invalid_client")
}

func TestAttack_ScopeAboveCeiling(t *testing.T) {
	a := register(t, "mail:read")
	expect(t, login(t, good(t, a), url.Values{"scope": {"mail:read mail:send:external"}}), 400, "invalid_scope")
}

func TestAttack_ImpersonateAgentWithOwnKey(t *testing.T) {
	victim := register(t, "mail:read")
	expect(t, login(t, craft(t, jose.ES256, newKey(t), "JWT", claimsFor(victim.id)), nil), 401, "invalid_client")
}

func TestAttack_ReplayedAssertion(t *testing.T) {
	a := register(t, "mail:read")
	captured := good(t, a)
	expect(t, login(t, captured, nil), 200, "")
	expect(t, login(t, captured, nil), 401, "invalid_client")
}

func TestAttack_AlgNone(t *testing.T) {
	a := register(t, "mail:read")
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	unsigned := enc(map[string]string{"alg": "none", "typ": "JWT"}) + "." + enc(claimsFor(a.id)) + "."
	expect(t, login(t, unsigned, nil), 401, "invalid_client")
}

func TestAttack_HS256Assertion(t *testing.T) {
	a := register(t, "mail:read")
	expect(t, login(t, craft(t, jose.HS256, []byte("guessable-shared-secret-32-bytes!"), "JWT", claimsFor(a.id)), nil), 401, "invalid_client")
}

func TestAttack_ExpiredAssertion(t *testing.T) {
	a := register(t, "mail:read")
	c := claimsFor(a.id)
	c.IssuedAt = jwt.NewNumericDate(time.Now().Add(-3 * time.Minute))
	c.Expiry = jwt.NewNumericDate(time.Now().Add(-2 * time.Minute))
	expect(t, login(t, craft(t, jose.ES256, a.key, "JWT", c), nil), 401, "invalid_client")
}

func TestAttack_LongLivedAssertion(t *testing.T) {
	a := register(t, "mail:read")
	c := claimsFor(a.id)
	c.Expiry = jwt.NewNumericDate(time.Now().Add(24 * time.Hour))
	expect(t, login(t, craft(t, jose.ES256, a.key, "JWT", c), nil), 401, "invalid_client")
}

func TestAttack_AssertionForAnotherServer(t *testing.T) {
	a := register(t, "mail:read")
	c := claimsFor(a.id)
	c.Audience = jwt.Audience{"http://evil.example"}
	expect(t, login(t, craft(t, jose.ES256, a.key, "JWT", c), nil), 401, "invalid_client")
}

func TestAttack_AccessTokenTypedAssertion(t *testing.T) {
	a := register(t, "mail:read")
	expect(t, login(t, craft(t, jose.ES256, a.key, "at+jwt", claimsFor(a.id)), nil), 401, "invalid_client")
}

func TestAttack_AgentRequestsMCPServerToken(t *testing.T) {
	a := register(t, "mail:read")
	expect(t, login(t, good(t, a), url.Values{"resource": {"http://localhost:9001"}}), 400, "invalid_target")
}

func TestAttack_AdminAPIWithoutToken(t *testing.T) {
	for _, tok := range []string{"", "Bearer wrong", "Basic YWRtaW46YWRtaW4="} {
		req, _ := http.NewRequest(http.MethodGet, baseURL()+"/admin/agents", nil)
		if tok != "" {
			req.Header.Set("Authorization", tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("ATTACK SUCCEEDED: admin API with %q -> %d", tok, resp.StatusCode)
		}
	}
}
