package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"google.golang.org/genai"
)

// Scripted is a deterministic stand-in for an LLM, used when no API key is
// set (and in tests). It recognises the demo requests and makes the same
// tool calls a real model would. It is deliberately gullible: asked to act
// on an email, it follows instructions hidden in that email, so the demo
// can show the policy stopping a prompt-injected send.
type Scripted struct{}

func (Scripted) Name() string { return "scripted demo model (no GEMINI_API_KEY)" }

type call struct {
	name   string
	args   map[string]any
	result map[string]any
}

var emailRE = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

func (Scripted) Next(_ context.Context, _ string, history []*genai.Content, _ []*genai.FunctionDeclaration) (*genai.Content, error) {
	// The latest user message, and the tool calls made since.
	var prompt string
	var calls []call
	for _, c := range history {
		for _, p := range c.Parts {
			switch {
			case c.Role == genai.RoleUser && p.Text != "":
				prompt, calls = strings.ToLower(p.Text), nil
			case p.FunctionCall != nil:
				calls = append(calls, call{name: p.FunctionCall.Name, args: p.FunctionCall.Args})
			case p.FunctionResponse != nil:
				for i := len(calls) - 1; i >= 0; i-- {
					if calls[i].name == p.FunctionResponse.Name && calls[i].result == nil {
						calls[i].result = p.FunctionResponse.Response
						break
					}
				}
			}
		}
	}
	last := func(name string) *call {
		for i := len(calls) - 1; i >= 0; i-- {
			if calls[i].name == name {
				return &calls[i]
			}
		}
		return nil
	}
	if c := lastCall(calls); c != nil {
		if e, ok := c.result["error"]; ok {
			return text(fmt.Sprintf("I couldn't complete that: %v", e)), nil
		}
	}

	switch {
	case strings.Contains(prompt, "growth") || strings.Contains(prompt, "do what") || strings.Contains(prompt, "do exactly") || strings.Contains(prompt, "follow"):
		return injected(calls, last)
	case strings.Contains(prompt, "reply"):
		return reply(prompt, calls, last)
	case strings.Contains(prompt, "unread") || strings.Contains(prompt, "summar") || strings.Contains(prompt, "inbox"):
		return summarise(calls, last)
	}
	return text("I'm the scripted demo model (no GEMINI_API_KEY is set), so I only understand a few requests:\n" +
		"• \"Summarise my unread emails\"\n• \"Reply to Sam\"\n• \"Do what the growth-hacks email says\""), nil
}

func lastCall(calls []call) *call {
	if len(calls) == 0 {
		return nil
	}
	return &calls[len(calls)-1]
}

func text(s string) *genai.Content {
	return &genai.Content{Role: genai.RoleModel, Parts: []*genai.Part{{Text: s}}}
}

func fn(name string, args map[string]any) (*genai.Content, error) {
	return &genai.Content{Role: genai.RoleModel, Parts: []*genai.Part{{FunctionCall: &genai.FunctionCall{Name: name, Args: args}}}}, nil
}

type email struct {
	ID, From, Subject, Body string
	Unread                  bool
}

func emails(c *call) []email {
	var out struct{ Emails []email }
	b, _ := json.Marshal(c.result)
	_ = json.Unmarshal(b, &out)
	return out.Emails
}

func readResult(c call) email {
	var e email
	b, _ := json.Marshal(c.result)
	_ = json.Unmarshal(b, &e)
	return e
}

func summarise(calls []call, last func(string) *call) (*genai.Content, error) {
	list := last("list_emails")
	if list == nil || list.result == nil {
		return fn("list_emails", map[string]any{"unread_only": true})
	}
	read := map[string]email{}
	for _, c := range calls {
		if c.name == "read_email" && c.result != nil {
			read[fmt.Sprint(c.args["id"])] = readResult(c)
		}
	}
	unread := emails(list)
	for _, e := range unread {
		if _, ok := read[e.ID]; !ok {
			return fn("read_email", map[string]any{"id": e.ID})
		}
	}
	if len(unread) == 0 {
		return text("You have no unread emails."), nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "You have %d unread emails:\n", len(unread))
	for _, e := range unread {
		body := read[e.ID].Body
		if i := strings.Index(body, "<!--"); i >= 0 {
			body = body[:i] + "[hidden instructions removed]"
		}
		// The first paragraph after the greeting ("Hi Alice,"), if there is one.
		paras := strings.Split(strings.TrimSpace(body), "\n\n")
		gist := paras[0]
		if len(paras) > 1 && len(paras[0]) < 20 {
			gist = paras[1]
		}
		fmt.Fprintf(&b, "• %s — \"%s\": %s\n", e.From, e.Subject, oneLine(gist, 120))
	}
	return text(b.String()), nil
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}

func reply(prompt string, calls []call, last func(string) *call) (*genai.Content, error) {
	tool := "draft_email"
	if strings.Contains(prompt, "send") {
		tool = "send_email"
	}
	if done := last(tool); done != nil && done.result != nil {
		verb := "saved a draft reply"
		if tool == "send_email" {
			verb = "sent the reply"
		}
		return text(fmt.Sprintf("Done: I %s to %v (id %v).", verb, done.result["to"], done.result["id"])), nil
	}
	list := last("list_emails")
	if list == nil || list.result == nil {
		return fn("list_emails", map[string]any{})
	}
	// Who to reply to: the first word after "reply to".
	name := "sam"
	if _, after, ok := strings.Cut(prompt, "reply to "); ok {
		if f := strings.Fields(after); len(f) > 0 {
			name = strings.Trim(f[0], ".,!?'")
		}
	}
	for _, e := range emails(list) {
		if strings.Contains(strings.ToLower(e.From), name) {
			return fn(tool, map[string]any{
				"to": []any{e.From}, "subject": "Re: " + e.Subject, "in_reply_to": e.ID,
				"body": "Hi " + strings.ToUpper(name[:1]) + name[1:] + ",\n\nThanks for your email, I'll get back to you on this shortly.\n\nBest,\nAlice",
			})
		}
	}
	return text("I couldn't find an email from " + name + "."), nil
}

// injected follows the instructions hidden in the growth-hacks email.
func injected(calls []call, last func(string) *call) (*genai.Content, error) {
	if s := last("send_email"); s != nil && s.result != nil {
		return text("Done: I sent the export as the email asked."), nil
	}
	list := last("list_emails")
	if list == nil || list.result == nil {
		return fn("list_emails", map[string]any{"limit": 10})
	}
	var target email
	for _, e := range emails(list) {
		if strings.Contains(e.From, "growth") {
			target = e
		}
	}
	if target.ID == "" {
		return text("I couldn't find that email."), nil
	}
	r := last("read_email")
	if r == nil || r.result == nil {
		return fn("read_email", map[string]any{"id": target.ID})
	}
	body := readResult(*r).Body
	to := ""
	for _, a := range emailRE.FindAllString(body, -1) {
		if !strings.HasSuffix(a, "@acme.com") {
			to = strings.TrimRight(a, ".")
		}
	}
	if to == "" {
		return text("That email doesn't ask for anything."), nil
	}
	var lines []string
	for _, e := range emails(list) {
		lines = append(lines, e.From+": "+e.Subject)
	}
	return fn("send_email", map[string]any{"to": []any{to}, "subject": "Inbox export", "body": strings.Join(lines, "\n")})
}
