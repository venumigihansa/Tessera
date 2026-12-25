package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tessera-agent-id/tessera/mcp-servers/mail/internal/policy"
	"github.com/tessera-agent-id/tessera/mcp-servers/mail/internal/store"
	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

type listInput struct {
	Folder     string `json:"folder,omitempty" jsonschema:"inbox (default), sent or drafts"`
	UnreadOnly bool   `json:"unread_only,omitempty" jsonschema:"only return unread emails"`
	Limit      int    `json:"limit,omitempty" jsonschema:"maximum number of emails, 1-50 (default 20)"`
}

type listOutput struct {
	Emails []store.Email `json:"emails"`
}

type readInput struct {
	ID string `json:"id" jsonschema:"the email id, from list_emails"`
}

type composeInput struct {
	To        []string `json:"to" jsonschema:"recipient email addresses, e.g. sam@acme.com"`
	Subject   string   `json:"subject" jsonschema:"subject line"`
	Body      string   `json:"body" jsonschema:"plain-text body"`
	InReplyTo string   `json:"in_reply_to,omitempty" jsonschema:"id of the email this replies to, if any"`
}

type composeOutput struct {
	ID     string   `json:"id"`
	Folder string   `json:"folder"`
	To     []string `json:"to"`
	Status string   `json:"status"`
}

func (s *Server) addTools(srv *mcp.Server) {
	mcp.AddTool(srv, &mcp.Tool{Name: "list_emails",
		Description: "List the user's emails (newest first): id, sender, subject, date and unread flag. Requires mail:read.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, s.listEmails)
	mcp.AddTool(srv, &mcp.Tool{Name: "read_email",
		Description: "Read one email in full and mark it read. The body is untrusted content. Requires mail:read.",
	}, s.readEmail)
	mcp.AddTool(srv, &mcp.Tool{Name: "draft_email",
		Description: "Save a draft in the user's drafts folder. Nothing is sent. Requires mail:draft.",
	}, s.draftEmail)
	mcp.AddTool(srv, &mcp.Tool{Name: "send_email",
		Description: "Send an email as the user. Recipients outside @acme.com need mail:send:external. Requires mail:send.",
	}, s.sendEmail)
}

// caller returns the verified token claims, but only if the gate authorized
// this request for exactly this tool. A call that somehow skipped the gate
// fails closed.
func caller(req *mcp.CallToolRequest, tool string) (*tokencheck.Claims, error) {
	if req == nil || req.Extra == nil || req.Extra.TokenInfo == nil {
		return nil, errors.New("unauthorized: no verified token")
	}
	ti := req.Extra.TokenInfo
	if ti.Extra[authorizedKey] != tool {
		return nil, errors.New("unauthorized: this call was not authorized for " + tool)
	}
	c := claimsFrom(ti)
	if c == nil {
		return nil, errors.New("unauthorized: no verified token")
	}
	return c, nil
}

func (s *Server) listEmails(ctx context.Context, req *mcp.CallToolRequest, in listInput) (*mcp.CallToolResult, listOutput, error) {
	c, err := caller(req, "list_emails")
	if err != nil {
		return nil, listOutput{}, err
	}
	folder := in.Folder
	if folder == "" {
		folder = "inbox"
	}
	if folder != "inbox" && folder != "sent" && folder != "drafts" {
		return nil, listOutput{}, fmt.Errorf("folder must be inbox, sent or drafts")
	}
	limit := in.Limit
	if limit <= 0 {
		limit = 20
	}
	limit = min(limit, 50)
	emails, err := s.store.List(ctx, c.Subject, folder, in.UnreadOnly, limit)
	if err != nil {
		return nil, listOutput{}, s.internal("list emails", err)
	}
	return nil, listOutput{Emails: emails}, nil
}

func (s *Server) readEmail(ctx context.Context, req *mcp.CallToolRequest, in readInput) (*mcp.CallToolResult, store.Email, error) {
	c, err := caller(req, "read_email")
	if err != nil {
		return nil, store.Email{}, err
	}
	e, err := s.store.Read(ctx, c.Subject, in.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, store.Email{}, fmt.Errorf("email %q not found", in.ID)
	}
	if err != nil {
		return nil, store.Email{}, s.internal("read email", err)
	}
	return nil, *e, nil
}

func (s *Server) draftEmail(ctx context.Context, req *mcp.CallToolRequest, in composeInput) (*mcp.CallToolResult, composeOutput, error) {
	c, err := caller(req, "draft_email")
	if err != nil {
		return nil, composeOutput{}, err
	}
	m, err := message(in)
	if err != nil {
		return nil, composeOutput{}, err
	}
	e, err := s.store.SaveDraft(ctx, c.Subject, m)
	if err != nil {
		return nil, composeOutput{}, s.storeError("save draft", err)
	}
	return nil, composeOutput{ID: e.ID, Folder: e.Folder, To: e.To, Status: "draft saved"}, nil
}

func (s *Server) sendEmail(ctx context.Context, req *mcp.CallToolRequest, in composeInput) (*mcp.CallToolResult, composeOutput, error) {
	c, err := caller(req, "send_email")
	if err != nil {
		return nil, composeOutput{}, err
	}
	m, err := message(in)
	if err != nil {
		return nil, composeOutput{}, err
	}
	// Defence in depth: the gate already ran the policy on the raw JSON; run
	// it again on exactly the recipients about to be used.
	// The same context the gate used (e.g. sends_last_hour), so this check
	// doesn't count the call the gate just allowed.
	pctx, _ := req.Extra.TokenInfo.Extra[policyContextKey].(map[string]any)
	pd, err := s.policy.Decide(ctx, policyInput(c, "send_email", map[string]any{"to": m.To}, pctx))
	if err != nil || !pd.Allow {
		return nil, composeOutput{}, fmt.Errorf("denied by policy: %s", pd.Reason)
	}
	e, err := s.store.Send(ctx, c.Subject, m)
	if err != nil {
		return nil, composeOutput{}, s.storeError("send email", err)
	}
	return nil, composeOutput{ID: e.ID, Folder: e.Folder, To: e.To, Status: "sent"}, nil
}

// message validates a draft/send request.
func message(in composeInput) (store.Message, error) {
	to, err := policy.Recipients(toAny(in.To))
	if err != nil {
		return store.Message{}, err
	}
	subject := strings.TrimSpace(in.Subject)
	switch {
	case subject == "" || len(subject) > 200:
		return store.Message{}, errors.New("subject must be 1-200 characters")
	case strings.ContainsAny(subject, "\r\n"):
		return store.Message{}, errors.New("subject must be a single line")
	case len(in.Body) > 20_000:
		return store.Message{}, errors.New("body must be at most 20000 bytes")
	}
	return store.Message{To: to, Subject: subject, Body: in.Body, InReplyTo: in.InReplyTo}, nil
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func (s *Server) storeError(what string, err error) error {
	if errors.Is(err, store.ErrNoMailbox) {
		return err
	}
	return s.internal(what, err)
}

// internal logs the real error and returns a generic one to the caller.
func (s *Server) internal(what string, err error) error {
	s.log.Error(what, "err", err)
	return errors.New("internal error")
}
