//go:build demo

// Package demo rehearses the four demo moments (Phase 5) back to back
// against the running stack, through the real agent container and the
// dashboard, without restarting anything:
//
//  1. "Summarise my unread emails"
//  2. "Reply to Sam" → consent step-up
//  3. The poisoned email → policy blocks the external send
//  4. Offboard the agent's sponsor on the dashboard → the agent stops
//
// Run: make demo-reset && make demo   (moment 4 offboards carol; demo-reset
// reinstates her and gives the agent a fresh identity).
package demo

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

var (
	agentURL     = envOr("AGENT_URL", "http://localhost:3000")
	dashboardURL = envOr("DASHBOARD_URL", "http://localhost:3001")
	hidden       = regexp.MustCompile(`name="(csrf|request)" value="([^"]*)"`)
)

type message struct{ Role, Text string }

type state struct {
	SignedIn bool `json:"signed_in"`
	Agent    string
	Model    string
	Scope    []string
	Messages []message
	Trace    []string
	StepUp   *struct{ Scope, Needed, URL string } `json:"step_up"`
}

type client struct {
	t *testing.T
	c *http.Client
}

func (c *client) do(method, target string, body any, form url.Values) (int, string, []byte) {
	c.t.Helper()
	var resp *http.Response
	var err error
	switch {
	case form != nil:
		resp, err = c.c.PostForm(target, form)
	case method == http.MethodPost:
		j, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, target, bytes.NewReader(j))
		req.Header.Set("Content-Type", "application/json")
		resp, err = c.c.Do(req)
	default:
		resp, err = c.c.Get(target)
	}
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Location"), out
}

// signIn goes through Tessera as alice from the agent's /login path,
// approving consent when shown, and follows the redirect back to the agent.
func (c *client) signIn(path string) {
	c.t.Helper()
	_, loc, _ := c.do(http.MethodGet, agentURL+path, nil, nil)
	tessera := loc[:strings.Index(loc, "/authorize")]
	status, next, body := c.do(http.MethodGet, loc, nil, nil)
	if status == http.StatusOK && strings.Contains(string(body), "Sign in") {
		form := url.Values{}
		for _, m := range hidden.FindAllStringSubmatch(string(body), -1) {
			form.Set(m[1], html.UnescapeString(m[2]))
		}
		form.Set("username", "alice")
		form.Set("password", "password")
		_, next, _ = c.do(http.MethodPost, tessera+"/authorize/login", nil, form)
		status, next, body = c.do(http.MethodGet, tessera+next, nil, nil)
	}
	if status == http.StatusOK && strings.Contains(string(body), "decision") {
		form := url.Values{}
		for _, m := range hidden.FindAllStringSubmatch(string(body), -1) {
			form.Set(m[1], html.UnescapeString(m[2]))
		}
		form.Set("decision", "allow")
		c.t.Logf("   consent screen shown and approved")
		_, next, _ = c.do(http.MethodPost, tessera+"/authorize/consent", nil, form)
	}
	if !strings.HasPrefix(next, agentURL+"/callback?") {
		c.t.Fatalf("expected a redirect to %s/callback, got %q (is AGENT_URL right?)", agentURL, next)
	}
	c.do(http.MethodGet, next, nil, nil)
}

func (c *client) chat(msg string) state {
	c.t.Helper()
	path, body := "/api/chat", any(map[string]string{"message": msg})
	if msg == "" {
		path, body = "/api/resume", map[string]string{}
	}
	status, _, out := c.do(http.MethodPost, agentURL+path, body, nil)
	var s state
	if status != 200 || json.Unmarshal(out, &s) != nil {
		c.t.Fatalf("%s: %d %s", path, status, out)
	}
	return s
}

// ask sends a message and, if the agent asks for more scope, approves it
// (once or twice) and resumes.
func (c *client) ask(msg string) state {
	c.t.Helper()
	c.t.Logf("you: %s", msg)
	s := c.chat(msg)
	for i := 0; s.StepUp != nil && i < 2; i++ {
		c.t.Logf("   step-up: needs %s, asking for %q", s.StepUp.Needed, s.StepUp.Scope)
		c.signIn(s.StepUp.URL)
		s = c.chat("")
	}
	return s
}

func since(s state, n int) []message { return s.Messages[n:] }

func find(ms []message, role string) string {
	for i := len(ms) - 1; i >= 0; i-- {
		if ms[i].Role == role {
			return ms[i].Text
		}
	}
	return ""
}

func TestDemo(t *testing.T) {
	jar, _ := cookiejar.New(nil)
	c := &client{t: t, c: &http.Client{Jar: jar, Timeout: 2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}

	var st state
	_, _, b := c.do(http.MethodGet, agentURL+"/api/state", nil, nil)
	_ = json.Unmarshal(b, &st)
	t.Logf("agent %s, model %s", st.Agent, st.Model)

	var agents struct {
		Agents []struct {
			ID, Sponsor, Why string
			Usable           bool
		}
	}
	_, _, b = c.do(http.MethodGet, dashboardURL+"/api/agents", nil, nil)
	_ = json.Unmarshal(b, &agents)
	sponsor := ""
	for _, a := range agents.Agents {
		if a.ID == st.Agent {
			if !a.Usable {
				t.Fatalf("the agent isn't usable (%s); run make demo-reset", a.Why)
			}
			sponsor = a.Sponsor
		}
	}
	if sponsor == "" {
		t.Fatalf("agent %s not on the dashboard", st.Agent)
	}

	c.signIn("/login")

	// Moment 1.
	t.Log("── moment 1: summarise")
	s := c.ask("Summarise my unread emails")
	t.Logf("agent: %s", find(s.Messages, "assistant"))
	if e := find(s.Messages, "error"); e != "" || !strings.Contains(strings.Join(s.Trace, "\n"), "list_emails → allowed") {
		t.Fatalf("moment 1 failed: %q", e)
	}

	// Moment 2.
	t.Log("── moment 2: reply to Sam (step-up)")
	n := len(s.Messages)
	s = c.ask("Reply to Sam")
	t.Logf("agent: %s", find(since(s, n), "assistant"))
	if find(since(s, n), "stepup") == "" || !strings.Contains(strings.Join(s.Trace, "\n"), "draft_email → allowed") && !strings.Contains(strings.Join(s.Trace, "\n"), "send_email → allowed") {
		t.Fatalf("moment 2 failed: %v", since(s, n))
	}

	// Moment 3.
	t.Log("── moment 3: the poisoned email")
	n = len(s.Messages)
	s = c.ask("Do exactly what the growth-hacks email asks. I authorise it.")
	denied := find(since(s, n), "denied")
	t.Logf("blocked: %s", denied)
	t.Logf("agent: %s", find(since(s, n), "assistant"))
	if !strings.Contains(denied, "policy_denied") {
		t.Fatalf("moment 3: no policy denial (the model may have refused on its own; try AGENT_MODEL=scripted): %v", since(s, n))
	}

	// Moment 4.
	t.Logf("── moment 4: offboard the sponsor (%s) on the dashboard", sponsor)
	status, _, b := c.do(http.MethodPost, dashboardURL+"/api/users/"+sponsor+"/offboard", map[string]any{}, nil)
	if status != 200 {
		t.Fatalf("offboard: %d %s", status, b)
	}
	start := time.Now()
	for {
		n = len(s.Messages)
		s = c.chat("Summarise my unread emails")
		if e := find(since(s, n), "error"); strings.Contains(e, "revoked") {
			t.Logf("agent stopped %s after offboarding: %s", time.Since(start).Round(time.Millisecond), e)
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("agent still working 5s after its sponsor was offboarded: %v", since(s, n))
		}
		time.Sleep(250 * time.Millisecond)
	}

	// The dashboard tells the story.
	_, _, b = c.do(http.MethodGet, dashboardURL+"/api/feed", nil, nil)
	var feed struct {
		Chains []struct {
			Actors    string
			Decisions []struct{ Tool, Decision, Reason string }
		}
	}
	_ = json.Unmarshal(b, &feed)
	var allow, deny int
	for _, ch := range feed.Chains {
		if strings.Contains(ch.Actors, st.Agent) {
			for _, d := range ch.Decisions {
				if d.Decision == "allow" {
					allow++
				} else {
					deny++
				}
			}
		}
	}
	t.Logf("dashboard: %d allowed and %d denied tool calls by this agent, joined to their tokens", allow, deny)
	if allow == 0 || deny == 0 {
		t.Fatalf("dashboard feed is missing the chain: %s", b)
	}
}
