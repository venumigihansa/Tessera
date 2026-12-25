// Package store holds the Mail MCP server's data: mailboxes, emails and the
// server's own decision log.
package store

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tessera-agent-id/tessera/pkg/pgmigrate"
)

//go:embed migrations/*.sql
var migrations embed.FS

const migrationLockID = 7_311_101

var (
	ErrNotFound  = errors.New("email not found")
	ErrNoMailbox = errors.New("this user has no mailbox")
)

// Migrate applies the Mail server's pending migrations.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return pgmigrate.Migrate(ctx, pool, migrations, "migrations", migrationLockID)
}

// Email is one message. Owner is the mailbox (Tessera user ID) it belongs to.
type Email struct {
	ID        string    `json:"id"`
	Folder    string    `json:"folder"`
	From      string    `json:"from"`
	To        []string  `json:"to"`
	Subject   string    `json:"subject"`
	Body      string    `json:"body,omitempty"`
	Unread    bool      `json:"unread"`
	InReplyTo string    `json:"in_reply_to,omitempty"`
	Date      time.Time `json:"date"`
}

// Store is backed by Postgres. Every query is scoped to one owner, so a user
// (and any agent acting for them) only ever sees their own mailbox.
type Store struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Address returns the email address of a user's mailbox.
func (s *Store) Address(ctx context.Context, userID string) (string, error) {
	var addr string
	err := s.pool.QueryRow(ctx, "SELECT address FROM mailboxes WHERE user_id = $1", userID).Scan(&addr)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNoMailbox
	}
	return addr, err
}

// List returns the owner's emails in a folder, newest first, without bodies.
func (s *Store) List(ctx context.Context, owner, folder string, unreadOnly bool, limit int) ([]Email, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, folder, from_addr, to_addrs, subject, '', unread, COALESCE(in_reply_to, ''), created_at
		FROM emails WHERE owner = $1 AND folder = $2 AND (NOT $3 OR unread)
		ORDER BY created_at DESC, id LIMIT $4`, owner, folder, unreadOnly, limit)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, scanEmail)
	if out == nil {
		out = []Email{}
	}
	return out, err
}

// Read returns one of the owner's emails and marks it read.
func (s *Store) Read(ctx context.Context, owner, id string) (*Email, error) {
	rows, err := s.pool.Query(ctx, `
		UPDATE emails SET unread = false WHERE owner = $1 AND id = $2
		RETURNING id, folder, from_addr, to_addrs, subject, body, false, COALESCE(in_reply_to, ''), created_at`, owner, id)
	if err != nil {
		return nil, err
	}
	e, err := pgx.CollectExactlyOneRow(rows, scanEmail)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound // also for someone else's email: no existence oracle
	}
	return &e, err
}

// Message is the input for a draft or a sent email.
type Message struct {
	To        []string
	Subject   string
	Body      string
	InReplyTo string
}

// SaveDraft stores a draft in the owner's drafts folder.
func (s *Store) SaveDraft(ctx context.Context, owner string, m Message) (*Email, error) {
	from, err := s.Address(ctx, owner)
	if err != nil {
		return nil, err
	}
	return s.insert(ctx, s.pool, owner, "drafts", from, m, false)
}

// Send files the message in the sender's sent folder and delivers a copy to
// every recipient that has a mailbox here. Nothing leaves this database.
func (s *Store) Send(ctx context.Context, owner string, m Message) (*Email, error) {
	from, err := s.Address(ctx, owner)
	if err != nil {
		return nil, err
	}
	var sent *Email
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if sent, err = s.insert(ctx, tx, owner, "sent", from, m, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT user_id FROM mailboxes WHERE lower(address) = ANY($1)", lower(m.To))
		if err != nil {
			return err
		}
		recipients, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, r := range recipients {
			if _, err := s.insert(ctx, tx, r, "inbox", from, m, true); err != nil {
				return err
			}
		}
		return nil
	})
	return sent, err
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func (s *Store) insert(ctx context.Context, q querier, owner, folder, from string, m Message, unread bool) (*Email, error) {
	id, err := NewID()
	if err != nil {
		return nil, err
	}
	var reply *string
	if m.InReplyTo != "" {
		reply = &m.InReplyTo
	}
	rows, err := q.Query(ctx, `
		INSERT INTO emails (id, owner, folder, from_addr, to_addrs, subject, body, unread, in_reply_to)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id, folder, from_addr, to_addrs, subject, body, unread, COALESCE(in_reply_to, ''), created_at`,
		id, owner, folder, from, m.To, m.Subject, m.Body, unread, reply)
	if err != nil {
		return nil, err
	}
	e, err := pgx.CollectExactlyOneRow(rows, scanEmail)
	return &e, err
}

func scanEmail(row pgx.CollectableRow) (Email, error) {
	var e Email
	err := row.Scan(&e.ID, &e.Folder, &e.From, &e.To, &e.Subject, &e.Body, &e.Unread, &e.InReplyTo, &e.Date)
	return e, err
}

// --- decision log -----------------------------------------------------------

// Decision is one entry of the Mail server's decision log.
type Decision struct {
	At       time.Time      `json:"at"`
	JTI      string         `json:"jti"`
	Subject  string         `json:"sub"`
	ClientID string         `json:"client_id"`
	Actors   []string       `json:"act"`
	Tool     string         `json:"tool"`
	Decision string         `json:"decision"` // allow | deny
	Reason   string         `json:"reason"`
	Details  map[string]any `json:"details,omitempty"`
	// PolicyVersion is the hash of the policy files that decided, if the policy was asked.
	PolicyVersion string `json:"policy_version,omitempty"`
}

// RecordDecision appends to the decision log.
func (s *Store) RecordDecision(ctx context.Context, d Decision) error {
	return insertDecision(ctx, s.pool, d)
}

type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func insertDecision(ctx context.Context, db execer, d Decision) error {
	if d.Actors == nil {
		d.Actors = []string{}
	}
	details, err := json.Marshal(d.Details)
	if err != nil {
		return err
	}
	if d.Details == nil {
		details = []byte("{}")
	}
	_, err = db.Exec(ctx, `
		INSERT INTO decisions (jti, sub, client_id, actors, tool, decision, reason, details, policy_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		d.JTI, d.Subject, d.ClientID, d.Actors, d.Tool, d.Decision, d.Reason, details, d.PolicyVersion)
	return err
}

// Decisions returns the newest decision log entries, optionally for one jti.
func (s *Store) Decisions(ctx context.Context, jti string, limit int) ([]Decision, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT at, jti, sub, client_id, actors, tool, decision, reason, details, policy_version
		FROM decisions WHERE ($1 = '' OR jti = $1) ORDER BY id DESC LIMIT $2`, jti, limit)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Decision, error) {
		var d Decision
		err := row.Scan(&d.At, &d.JTI, &d.Subject, &d.ClientID, &d.Actors, &d.Tool, &d.Decision, &d.Reason, &d.Details, &d.PolicyVersion)
		return d, err
	})
	if out == nil {
		out = []Decision{}
	}
	return out, err
}

// DecideCounted gives decide the number of calls to tool the agent was
// allowed within the last window, and records the decision it returns, in one
// transaction holding a per-agent lock. Concurrent calls by the same agent are
// serialized, so racing requests can't push it past a limit.
func (s *Store) DecideCounted(ctx context.Context, clientID, tool string, window time.Duration, decide func(n int) Decision) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 7311102))", clientID+"/"+tool); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FROM decisions
			WHERE client_id = $1 AND tool = $2 AND decision = 'allow' AND at > now() - make_interval(secs => $3)`,
			clientID, tool, window.Seconds()).Scan(&n); err != nil {
			return err
		}
		return insertDecision(ctx, tx, decide(n))
	})
}

// NewID returns "msg_" followed by 64 random bits in hex.
func NewID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "msg_" + hex.EncodeToString(b), nil
}

func lower(addrs []string) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = strings.ToLower(a)
	}
	return out
}
