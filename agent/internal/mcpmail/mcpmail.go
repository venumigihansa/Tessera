// Package mcpmail is the agent's MCP client for the Mail server: discovery
// (401 → protected resource metadata → authorization server metadata) and
// tool calls that turn HTTP-level refusals into typed errors, so the agent
// knows when to ask the user for more scope (step-up).
package mcpmail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// Discovery is what the agent learns about the Mail server and its
// authorization server before anyone logs in.
type Discovery struct {
	Resource              string   // canonical URL: the aud a Mail token must carry
	ScopesSupported       []string // from the protected resource metadata
	Issuer                string
	AuthorizationEndpoint string
	TokenEndpoint         string
	Steps                 []string // human-readable trace for the UI
}

// Discover follows the MCP authorization spec from a bare 401.
func Discover(ctx context.Context, hc *http.Client, endpoint string) (*Discovery, error) {
	d := &Discovery{}
	// 1. Call without a token: expect 401 with resource_metadata.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
		strings.NewReader(`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		return nil, fmt.Errorf("discovery: expected 401 from %s, got %s", endpoint, resp.Status)
	}
	cs, err := oauthex.ParseWWWAuthenticate(resp.Header.Values("WWW-Authenticate"))
	if err != nil || len(cs) == 0 || cs[0].Params["resource_metadata"] == "" {
		return nil, fmt.Errorf("discovery: 401 without resource_metadata (%v)", err)
	}
	metadataURL := cs[0].Params["resource_metadata"]
	d.Steps = append(d.Steps, "POST "+endpoint+" without a token → 401, resource_metadata="+metadataURL)

	// 2. Protected resource metadata (RFC 9728). The SDK checks that its
	// "resource" matches the server we called.
	prm, err := oauthex.GetProtectedResourceMetadata(ctx, metadataURL, strings.TrimSuffix(endpoint, "/mcp"), hc)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	if len(prm.AuthorizationServers) != 1 {
		return nil, fmt.Errorf("discovery: expected one authorization server, got %v", prm.AuthorizationServers)
	}
	d.Resource, d.ScopesSupported, d.Issuer = prm.Resource, prm.ScopesSupported, prm.AuthorizationServers[0]
	d.Steps = append(d.Steps, fmt.Sprintf("protected resource metadata: resource=%s, authorization server=%s, scopes=%v", d.Resource, d.Issuer, d.ScopesSupported))

	// 3. Authorization server metadata (RFC 8414). Its issuer must be exactly
	// the one the resource named (no mix-ups).
	var asm struct {
		Issuer                string   `json:"issuer"`
		AuthorizationEndpoint string   `json:"authorization_endpoint"`
		TokenEndpoint         string   `json:"token_endpoint"`
		GrantTypesSupported   []string `json:"grant_types_supported"`
		ChallengeMethods      []string `json:"code_challenge_methods_supported"`
	}
	if err := getJSON(ctx, hc, d.Issuer+"/.well-known/oauth-authorization-server", &asm); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	if asm.Issuer != d.Issuer {
		return nil, fmt.Errorf("discovery: authorization server metadata issuer %q != %q", asm.Issuer, d.Issuer)
	}
	if !slices.Contains(asm.ChallengeMethods, "S256") || !slices.Contains(asm.GrantTypesSupported, "urn:ietf:params:oauth:grant-type:token-exchange") {
		return nil, errors.New("discovery: authorization server lacks PKCE S256 or token exchange")
	}
	d.AuthorizationEndpoint, d.TokenEndpoint = asm.AuthorizationEndpoint, asm.TokenEndpoint
	d.Steps = append(d.Steps, "authorization server metadata: issuer="+asm.Issuer+", authorize="+asm.AuthorizationEndpoint+", token="+asm.TokenEndpoint)
	return d, nil
}

func getJSON(ctx context.Context, hc *http.Client, url string, out any) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// StepUpError: the token lacks a scope the tool needs (403
// insufficient_scope). Scope is what the server asked for.
type StepUpError struct{ Scope, Description string }

func (e *StepUpError) Error() string { return "insufficient_scope: needs " + e.Scope }

// DeniedError: the Mail server's policy refused the call (403 policy_denied),
// or the request was invalid (400). Asking for more scope won't help.
type DeniedError struct{ Code, Reason string }

func (e *DeniedError) Error() string { return e.Code + ": " + e.Reason }

// ErrUnauthorized: the token was rejected (401): expired, revoked, or the
// agent was disabled.
var ErrUnauthorized = errors.New("the Mail server rejected the token (401)")

// failure is the last non-2xx HTTP response, captured below the MCP SDK so
// the agent can see the status and WWW-Authenticate header.
type failure struct {
	status  int
	wwwAuth []string
	body    []byte
}

type capture struct {
	token string
	base  http.RoundTripper
	mu    sync.Mutex
	last  *failure
}

func (c *capture) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.base.RoundTrip(r)
	if err != nil || resp.StatusCode < 400 {
		return resp, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	c.mu.Lock()
	c.last = &failure{status: resp.StatusCode, wwwAuth: resp.Header.Values("WWW-Authenticate"), body: body}
	c.mu.Unlock()
	return resp, nil
}

func (c *capture) take() *failure {
	c.mu.Lock()
	defer c.mu.Unlock()
	f := c.last
	c.last = nil
	return f
}

// Session is an MCP session with one Mail token.
type Session struct {
	cs  *mcp.ClientSession
	cap *capture
}

// Connect opens an MCP session to endpoint using token.
func Connect(ctx context.Context, base http.RoundTripper, endpoint, token string) (*Session, error) {
	if base == nil {
		base = http.DefaultTransport
	}
	cap := &capture{token: token, base: base}
	c := mcp.NewClient(&mcp.Implementation{Name: "tessera-agent", Version: "0.1"}, nil)
	cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint, HTTPClient: &http.Client{Transport: cap}, MaxRetries: -1,
	}, nil)
	if err != nil {
		if f := cap.take(); f != nil {
			return nil, classify(f)
		}
		return nil, err
	}
	return &Session{cs: cs, cap: cap}, nil
}

// Tools lists the server's tools.
func (s *Session) Tools(ctx context.Context) ([]*mcp.Tool, error) {
	res, err := s.cs.ListTools(ctx, nil)
	if err != nil {
		return nil, s.wrap(err)
	}
	return res.Tools, nil
}

// Call runs one tool. A tool-level error (IsError) comes back as a result
// map with "error", for the model to read; HTTP refusals come back as
// *StepUpError, *DeniedError or ErrUnauthorized.
func (s *Session) Call(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	s.cap.take()
	res, err := s.cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return nil, s.wrap(err)
	}
	if res.IsError {
		var msg []string
		for _, c := range res.Content {
			if t, ok := c.(*mcp.TextContent); ok {
				msg = append(msg, t.Text)
			}
		}
		return map[string]any{"error": strings.Join(msg, " ")}, nil
	}
	out := map[string]any{}
	if b, err := json.Marshal(res.StructuredContent); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	if len(out) == 0 {
		for _, c := range res.Content {
			if t, ok := c.(*mcp.TextContent); ok {
				out["text"] = t.Text
			}
		}
	}
	return out, nil
}

// Close ends the session.
func (s *Session) Close() error { return s.cs.Close() }

func (s *Session) wrap(err error) error {
	if f := s.cap.take(); f != nil {
		return classify(f)
	}
	return err
}

func classify(f *failure) error {
	var body struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(f.body, &body)
	switch {
	case f.status == http.StatusUnauthorized:
		return ErrUnauthorized
	case f.status == http.StatusForbidden && body.Error == "insufficient_scope":
		scope := ""
		if cs, err := oauthex.ParseWWWAuthenticate(f.wwwAuth); err == nil && len(cs) > 0 {
			scope = cs[0].Params["scope"]
		}
		if scope == "" {
			return &DeniedError{Code: "insufficient_scope", Reason: "server did not say which scope is needed"}
		}
		return &StepUpError{Scope: scope, Description: body.Description}
	case body.Error != "":
		return &DeniedError{Code: body.Error, Reason: body.Description}
	default:
		return fmt.Errorf("mail server: HTTP %d: %s", f.status, bytes.TrimSpace(f.body))
	}
}
