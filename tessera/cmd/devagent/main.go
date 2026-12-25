// Command devagent is a demo agent for trying Phase 1b by hand.
//
// First run: it generates an ES256 key pair, registers itself through the
// admin API, and saves its ID and private key to .devagent.json.
// Every run: it signs a client assertion, logs in at POST /token and prints
// the token it got back, decoded.
//
//	go run ./tessera/cmd/devagent                  # register (once) and log in
//	go run ./tessera/cmd/devagent -scope mail:read # ask for less than the ceiling
//	go run ./tessera/cmd/devagent -new             # forget the saved agent, register a new one
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/go-jose/go-jose/v4"

	"github.com/tessera-agent-id/tessera/pkg/clientassertion"
)

type state struct {
	ID         string          `json:"id"`
	PrivateJWK jose.JSONWebKey `json:"private_jwk"`
}

func main() {
	base := flag.String("url", envOr("TESSERA_URL", "http://localhost:8080"), "Tessera base URL (must equal its issuer)")
	admin := flag.String("admin-token", os.Getenv("TESSERA_ADMIN_TOKEN"), "admin token, used only to register")
	ceiling := flag.String("ceiling", "mail:read mail:draft", "scope ceiling to register with")
	reqScope := flag.String("scope", "", "scope to request at login (default: the whole ceiling)")
	file := flag.String("state", ".devagent.json", "where the agent's ID and private key are saved")
	fresh := flag.Bool("new", false, "register a new agent even if one is saved")
	flag.Parse()

	if err := run(*base, *admin, *ceiling, *reqScope, *file, *fresh); err != nil {
		fmt.Fprintln(os.Stderr, "devagent:", err)
		os.Exit(1)
	}
}

func run(base, admin, ceiling, reqScope, file string, fresh bool) error {
	st, err := load(file)
	if fresh || errors.Is(err, os.ErrNotExist) {
		if st, err = register(base, admin, ceiling); err != nil {
			return err
		}
		if err := save(file, st); err != nil {
			return err
		}
		fmt.Printf("registered agent %s (saved to %s)\n\n", st.ID, file)
	} else if err != nil {
		return err
	} else {
		fmt.Printf("using saved agent %s from %s\n\n", st.ID, file)
	}

	key := st.PrivateJWK.Key.(*ecdsa.PrivateKey)
	assertion, err := clientassertion.New(key, st.ID, base)
	if err != nil {
		return err
	}
	fmt.Println("== client assertion (signed with the agent's private key)")
	printJWT(assertion)

	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_assertion_type": {clientassertion.Type},
		"client_assertion":      {assertion},
	}
	if reqScope != "" {
		form.Set("scope", reqScope)
	}
	resp, err := http.PostForm(base+"/token", form)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	fmt.Printf("== POST /token -> %s\n", resp.Status)
	if resp.StatusCode != http.StatusOK {
		fmt.Println(string(body))
		return errors.New("login failed")
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Scope       string `json:"scope"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return err
	}
	fmt.Printf("expires_in=%d scope=%q\n\n== access token (signed by Tessera)\n", tok.ExpiresIn, tok.Scope)
	printJWT(tok.AccessToken)
	fmt.Println("raw:", tok.AccessToken)
	return nil
}

func register(base, admin, ceiling string) (state, error) {
	if admin == "" {
		return state{}, errors.New("set TESSERA_ADMIN_TOKEN (or -admin-token) to register an agent")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return state{}, err
	}
	suffix := make([]byte, 3)
	_, _ = rand.Read(suffix)
	body, _ := json.Marshal(map[string]any{
		"name":          "devagent-" + hex.EncodeToString(suffix),
		"sponsor":       "usr_alice",                          // the accountable human (dev seed user)
		"public_jwk":    jose.JSONWebKey{Key: &key.PublicKey}, // public half only
		"scope_ceiling": strings.Fields(ceiling),
	})
	req, _ := http.NewRequest(http.MethodPost, base+"/admin/agents", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+admin)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return state{}, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		return state{}, fmt.Errorf("register: %s %s", resp.Status, out)
	}
	var a struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &a); err != nil {
		return state{}, err
	}
	return state{ID: a.ID, PrivateJWK: jose.JSONWebKey{Key: key}}, nil
}

// printJWT shows a JWT's header and payload. Anyone can do this: JWTs are
// encoded, not encrypted. The signature is what makes them trustworthy.
func printJWT(raw string) {
	parts := strings.Split(raw, ".")
	for i, name := range []string{"header", "payload"} {
		if i >= len(parts) {
			return
		}
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			continue
		}
		var pretty bytes.Buffer
		_ = json.Indent(&pretty, b, "  ", "  ")
		fmt.Printf("  %s: %s\n", name, pretty.String())
	}
	fmt.Println()
}

func load(file string) (state, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return state{}, err
	}
	var st state
	if err := json.Unmarshal(b, &st); err != nil {
		return state{}, fmt.Errorf("%s: %w", file, err)
	}
	if _, ok := st.PrivateJWK.Key.(*ecdsa.PrivateKey); !ok || st.ID == "" {
		return state{}, fmt.Errorf("%s: missing id or private key", file)
	}
	return st, nil
}

func save(file string, st state) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, b, 0o600) // contains a private key
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
