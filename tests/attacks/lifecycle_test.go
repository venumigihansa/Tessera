//go:build attacks

package attacks

// Attack suite, Phase 1f: agent lifecycle (sponsor, expiry, offboarding).

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/tessera-agent-id/tessera/pkg/oauthclient"
	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

// newUser creates a throwaway user, so offboarding it can't break the
// seeded alice and bob that the other tests use.
func newUser(t *testing.T) (id, username string) {
	t.Helper()
	username = "temp-" + strings.ToLower(strings.ReplaceAll(randHex(6), "_", "-"))
	resp := admin(t, http.MethodPost, "/admin/users", map[string]any{
		"username": username, "email": username + "@acme.com", "password": "temp-password",
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("create user: %s %s", resp.Status, b)
	}
	var u struct{ ID string }
	_ = json.NewDecoder(resp.Body).Decode(&u)
	return u.ID, username
}

// registerWith registers an agent with an explicit request body.
func registerWith(t *testing.T, body map[string]any) (agent, *http.Response) {
	t.Helper()
	key := newKey(t)
	body["name"] = "attack-" + randHex(6)
	body["public_jwk"] = jose.JSONWebKey{Key: &key.PublicKey}
	resp := admin(t, http.MethodPost, "/admin/agents", body)
	var a struct{ ID string }
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	_ = json.Unmarshal(b, &a)
	if a.ID != "" {
		t.Cleanup(func() { admin(t, http.MethodDelete, "/admin/agents/"+a.ID, nil).Body.Close() })
	}
	return agent{id: a.ID, key: key}, resp
}

func agentLogin(t *testing.T, a agent) string {
	t.Helper()
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {good(t, a)},
	}
	var tr oauthclient.TokenResponse
	if status, errCode := postJSON(t, "/token", form, &tr); status != http.StatusOK {
		t.Fatalf("agent login: %d %s", status, errCode)
	}
	return tr.AccessToken
}

func offboard(t *testing.T, userID string) {
	t.Helper()
	resp := admin(t, http.MethodPost, "/admin/users/"+userID+"/offboard", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("offboard: %s", resp.Status)
	}
}

// waitRejected polls the Mail validator until the token fails, or fails the
// test after 2s.
func waitRejected(t *testing.T, mail *tokencheck.Validator, token string) {
	t.Helper()
	start := time.Now()
	for {
		_, err := mail.Validate(context.Background(), token)
		if errors.Is(err, tokencheck.ErrInvalidToken) {
			t.Logf("token rejected at Mail after %s", time.Since(start).Round(time.Millisecond))
			return
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("ATTACK SUCCEEDED: token still accepted 2s later (err=%v)", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestAttack_RegisterAgentWithoutSponsor(t *testing.T) {
	gone, _ := newUser(t)
	offboard(t, gone)
	for name, body := range map[string]map[string]any{
		"no sponsor":         {"scope_ceiling": []string{"mail:read"}},
		"unknown sponsor":    {"sponsor": "usr_nobody", "scope_ceiling": []string{"mail:read"}},
		"offboarded sponsor": {"sponsor": gone, "scope_ceiling": []string{"mail:read"}},
		"owner, not sponsor": {"owner": "usr_bob", "scope_ceiling": []string{"mail:read"}},
		"expiry past 90d":    {"sponsor": "usr_bob", "scope_ceiling": []string{"mail:read"}, "expires_at": time.Now().Add(100 * 24 * time.Hour)},
	} {
		if _, resp := registerWith(t, body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("ATTACK SUCCEEDED (%s): registered with %s", name, resp.Status)
		}
	}
}

func TestAttack_ExpiredAgent(t *testing.T) {
	a, resp := registerWith(t, map[string]any{
		"sponsor": "usr_bob", "scope_ceiling": []string{"mail:read"},
		"expires_at": time.Now().Add(2 * time.Second),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register: %s", resp.Status)
	}
	at := agentLogin(t, a)
	res := tokenExchange(t, userToken(t), at, mailResource, "")
	if res.status != 200 {
		t.Fatalf("exchange: %+v", res)
	}
	time.Sleep(2100 * time.Millisecond)

	expect(t, login(t, good(t, a), nil), 401, "invalid_client")
	expectExchange(t, tokenExchange(t, userToken(t), at, mailResource, ""), 400, "invalid_request")
	waitRejected(t, mailServer(t), res.token)

	// Recertifying is the sponsor's call, not anyone else's.
	resp = admin(t, http.MethodPost, "/admin/agents/"+a.id+"/recertify", map[string]any{"sponsor": "usr_alice"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ATTACK SUCCEEDED: non-sponsor recertified the agent: %s", resp.Status)
	}
	resp = admin(t, http.MethodPost, "/admin/agents/"+a.id+"/recertify", map[string]any{"sponsor": "usr_bob"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sponsor recertify: %s", resp.Status)
	}
	agentLogin(t, a)
}

func TestAttack_AgentOutlivesOffboardedSponsor(t *testing.T) {
	sponsor, _ := newUser(t)
	a, resp := registerWith(t, map[string]any{"sponsor": sponsor, "scope_ceiling": []string{"mail:read"}})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register: %s", resp.Status)
	}
	at := agentLogin(t, a)
	res := tokenExchange(t, userToken(t), at, mailResource, "")
	mail := mailServer(t)
	if _, err := mail.Validate(context.Background(), res.token); err != nil {
		t.Fatalf("before offboarding: %v", err)
	}
	offboard(t, sponsor)
	waitRejected(t, mail, res.token)
	expect(t, login(t, good(t, a), nil), 401, "invalid_client")
	resp = admin(t, http.MethodPost, "/admin/agents/"+a.id+"/enable", nil)
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("ATTACK SUCCEEDED: re-enabled an agent whose sponsor left")
	}
}

func TestAttack_OffboardedUserKeepsAccess(t *testing.T) {
	id, username := newUser(t)
	l := newLogin(t)
	l.username, l.password = username, "temp-password"
	tr, err := oauthclient.ExchangeCode(context.Background(), nil, baseURL()+"/token", loginClient, loginRedirect, l.getCode(t), l.pkce.Verifier, "")
	if err != nil {
		t.Fatal(err)
	}
	_, at := agentToken(t, "mail:read")
	if res := tokenExchange(t, tr.AccessToken, at, mailResource, ""); res.status != 200 {
		t.Fatalf("exchange before offboarding: %+v", res)
	}
	offboard(t, id)
	// Their existing token stops exchanging, and they can't log in again.
	expectExchange(t, tokenExchange(t, tr.AccessToken, at, mailResource, ""), 400, "invalid_request")
	c := newBrowserClient()
	p := fetch(t, c, http.MethodGet, newLogin(t).authorizeURL(nil), nil)
	form := hiddenFields(p)
	form.Set("username", username)
	form.Set("password", "temp-password")
	if p := fetch(t, c, http.MethodPost, "/authorize/login", form); p.status == http.StatusSeeOther {
		t.Fatal("ATTACK SUCCEEDED: offboarded user logged in")
	}
}
