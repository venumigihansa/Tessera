// Package identity is the agent's own identity at Tessera: an EC P-256 key
// pair, the agent ID Tessera assigned when it was registered, and agent login
// (client_credentials + private_key_jwt) with a cached agent token.
package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/tessera-agent-id/tessera/pkg/clientassertion"
	"github.com/tessera-agent-id/tessera/pkg/oauthclient"
)

// Registration is what's needed to register the agent the first time.
type Registration struct {
	TesseraURL string // admin API base URL
	AdminToken string
	Name       string
	Sponsor    string // user ID of the person accountable for the agent
	Ceiling    []string
}

// stored is the state file: the agent's ID and private key.
type stored struct {
	ID  string          `json:"id"`
	Key jose.JSONWebKey `json:"private_jwk"`
}

// Identity is a registered agent.
type Identity struct {
	ID  string
	key *ecdsa.PrivateKey
}

// LoadOrRegister reads the identity from path, or registers a new agent and
// saves it there (mode 0600: it holds the private key). Registering through
// the admin API is a demo shortcut; in a real deployment a platform team
// registers agents and hands over only the key and ID.
func LoadOrRegister(ctx context.Context, hc *http.Client, path string, reg Registration) (*Identity, bool, error) {
	if b, err := os.ReadFile(path); err == nil {
		var s stored
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, false, fmt.Errorf("read %s: %w", path, err)
		}
		key, ok := s.Key.Key.(*ecdsa.PrivateKey)
		if !ok || s.ID == "" {
			return nil, false, fmt.Errorf("read %s: not an agent identity", path)
		}
		return &Identity{ID: s.ID, key: key}, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, false, err
	}
	body, _ := json.Marshal(map[string]any{
		"name": reg.Name, "sponsor": reg.Sponsor, "scope_ceiling": reg.Ceiling,
		"public_jwk": jose.JSONWebKey{Key: &key.PublicKey, Algorithm: string(jose.ES256), Use: "sig"},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reg.TesseraURL+"/admin/agents", bytes.NewReader(body))
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+reg.AdminToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("register agent: %w", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusCreated {
		return nil, false, fmt.Errorf("register agent: %s %s", resp.Status, rb)
	}
	var created struct{ ID string }
	if err := json.Unmarshal(rb, &created); err != nil || created.ID == "" {
		return nil, false, fmt.Errorf("register agent: unexpected response %s", rb)
	}
	out, _ := json.MarshalIndent(stored{ID: created.ID, Key: jose.JSONWebKey{Key: key, Algorithm: string(jose.ES256), Use: "sig"}}, "", "  ")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return nil, false, fmt.Errorf("save identity: %w", err)
	}
	return &Identity{ID: created.ID, key: key}, true, nil
}

// Agent logs the identity in at Tessera and caches its agent token.
type Agent struct {
	*Identity
	HTTP          *http.Client
	Issuer        string // the assertion's aud
	TokenEndpoint string

	mu    sync.Mutex
	token string
	exp   time.Time
}

// Token returns a valid agent token, logging in again shortly before the
// cached one expires.
func (a *Agent) Token(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token != "" && time.Until(a.exp) > 30*time.Second {
		return a.token, nil
	}
	assertion, err := clientassertion.New(a.key, a.ID, a.Issuer)
	if err != nil {
		return "", err
	}
	tr, err := oauthclient.ClientCredentials(ctx, a.HTTP, a.TokenEndpoint, assertion, "")
	if err != nil {
		return "", fmt.Errorf("agent login: %w", err)
	}
	a.token, a.exp = tr.AccessToken, time.Now().Add(time.Duration(tr.ExpiresIn)*time.Second)
	return a.token, nil
}

// Forget drops the cached token (after the agent was told it's invalid).
func (a *Agent) Forget() {
	a.mu.Lock()
	a.token = ""
	a.mu.Unlock()
}
