// Command devlogin logs a user in through the browser, the way an app would:
// the authorization code flow with PKCE, resource and the iss check.
//
//	go run ./tessera/cmd/devlogin                                  # aud = Tessera
//	go run ./tessera/cmd/devlogin -resource http://localhost:9001  # aud = Mail server
//	go run ./tessera/cmd/devlogin -scope "mail:read mail:send"     # triggers step-up consent
//
// It starts a tiny web server on 127.0.0.1:9999 to receive the redirect
// (the "devlogin" client's registered redirect URI), opens your browser on
// Tessera's login page, then exchanges the code and prints the token.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/tessera-agent-id/tessera/pkg/oauthclient"
)

const (
	clientID    = "devlogin"
	redirectURI = "http://127.0.0.1:9999/callback"
)

func main() {
	issuer := flag.String("issuer", envOr("TESSERA_URL", "http://localhost:8080"), "Tessera issuer URL")
	scope := flag.String("scope", "mail:read mail:draft", "scopes to ask for")
	resource := flag.String("resource", "", "resource server the token is for (default: Tessera itself)")
	noBrowser := flag.Bool("no-browser", false, "print the URL instead of opening a browser")
	flag.Parse()

	if err := run(*issuer, *scope, *resource, *noBrowser); err != nil {
		fmt.Fprintln(os.Stderr, "devlogin:", err)
		os.Exit(1)
	}
}

func run(issuer, scope, resource string, noBrowser bool) error {
	// 1. Discovery: learn the endpoints from Tessera's metadata.
	var meta struct {
		Issuer                string `json:"issuer"`
		AuthorizationEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint         string `json:"token_endpoint"`
	}
	resp, err := http.Get(issuer + "/.well-known/oauth-authorization-server")
	if err != nil {
		return err
	}
	err = json.NewDecoder(resp.Body).Decode(&meta)
	resp.Body.Close()
	if err != nil {
		return fmt.Errorf("discovery: %w", err)
	}
	if meta.Issuer != issuer { // RFC 8414 §3.3: the metadata must describe the server we asked
		return fmt.Errorf("discovery: issuer %q does not match %q", meta.Issuer, issuer)
	}

	// 2. PKCE + state, kept in memory only.
	pkce, err := oauthclient.NewPKCE()
	if err != nil {
		return err
	}
	state, err := oauthclient.NewState()
	if err != nil {
		return err
	}

	// 3. Listen for the redirect before sending the user off.
	ln, err := net.Listen("tcp", "127.0.0.1:9999")
	if err != nil {
		return fmt.Errorf("cannot listen on 127.0.0.1:9999 (is another devlogin running?): %w", err)
	}
	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		// 5. Check iss and state before trusting anything in the response.
		code, err := oauthclient.ParseCallback(r.URL.Query(), state, meta.Issuer)
		if err != nil {
			fmt.Fprintf(w, "Login failed: %v\nYou can close this tab.\n", err)
		} else {
			fmt.Fprintln(w, "Logged in. You can close this tab and go back to the terminal.")
		}
		select {
		case done <- result{code, err}:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// 4. Send the browser to Tessera.
	authURL := oauthclient.AuthRequest{
		AuthorizationEndpoint: meta.AuthorizationEndpoint,
		ClientID:              clientID,
		RedirectURI:           redirectURI,
		Scope:                 scope,
		State:                 state,
		CodeChallenge:         pkce.Challenge,
		Resource:              resource,
	}.URL()
	fmt.Println("Open this URL to log in (dev users: alice / bob, password: password):")
	fmt.Println(" ", authURL)
	if !noBrowser {
		openBrowser(authURL)
	}
	fmt.Println("\nWaiting for the browser…")

	var res result
	select {
	case res = <-done:
	case <-time.After(5 * time.Minute):
		return errors.New("timed out waiting for the login")
	}
	if res.err != nil {
		return res.err
	}
	fmt.Println("Got an authorization code. Exchanging it (with the PKCE verifier)…")

	// 6. Exchange the code + verifier for a token.
	tok, err := oauthclient.ExchangeCode(context.Background(), nil, meta.TokenEndpoint, clientID, redirectURI, res.code, pkce.Verifier, resource)
	if err != nil {
		return err
	}
	fmt.Printf("\n== user access token  (expires_in=%d, scope=%q)\n", tok.ExpiresIn, tok.Scope)
	printJWT(tok.AccessToken)
	fmt.Println("raw:", tok.AccessToken)
	return nil
}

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
}

func openBrowser(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	_ = cmd.Start()
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
