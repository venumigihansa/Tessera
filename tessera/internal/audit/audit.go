// Package audit records Tessera's own decisions (tokens issued, exchanged,
// denied and revoked; agent lifecycle changes), each tagged with the token's
// jti so it can later be joined with the Mail server's log.
//
// Entries are hash-chained: hash = SHA-256 of the entry's content plus the
// previous entry's hash. Changing, deleting or reordering any entry breaks
// every later link, which Verify detects. (Deleting the newest entries is not
// detectable this way; a real deployment would also anchor the head hash
// elsewhere.)
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Event types.
const (
	TokenIssued    = "token.issued"
	TokenExchanged = "token.exchanged"
	TokenDenied    = "token.denied"
	TokenRevoked   = "token.revoked"
	AgentCreated   = "agent.registered"
	AgentDisabled  = "agent.disabled"
	AgentEnabled   = "agent.enabled"
	AgentDeleted   = "agent.deleted"
	AgentRevoked   = "agent.revoked"
	// Phase 1f lifecycle.
	AgentRecertified = "agent.recertified"
	UserOffboarded   = "user.offboarded"
	UserCreated      = "user.created"
)

const lockID = 7_311_003

// Event is one decision.
type Event struct {
	Event    string         `json:"event"`
	Decision string         `json:"decision"` // "allow" or "deny"
	JTI      string         `json:"jti,omitempty"`
	Subject  string         `json:"sub,omitempty"`
	ClientID string         `json:"client_id,omitempty"`
	Actors   []string       `json:"actors,omitempty"` // act chain, current actor first
	Reason   string         `json:"reason,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
}

// Entry is a stored event.
type Entry struct {
	ID       int64           `json:"id"`
	At       time.Time       `json:"at"`
	Event    string          `json:"event"`
	Decision string          `json:"decision"`
	JTI      string          `json:"jti,omitempty"`
	Subject  string          `json:"sub,omitempty"`
	ClientID string          `json:"client_id,omitempty"`
	Actors   json.RawMessage `json:"actors"`
	Reason   string          `json:"reason,omitempty"`
	Details  json.RawMessage `json:"details"`
	PrevHash string          `json:"prev_hash"`
	Hash     string          `json:"hash"`
}

type Log struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Log { return &Log{pool: pool} }

// Record appends an event to the chain.
func (l *Log) Record(ctx context.Context, e Event) error {
	actors := e.Actors
	if actors == nil {
		actors = []string{}
	}
	actorsJSON, err := json.Marshal(actors)
	if err != nil {
		return err
	}
	details := e.Details
	if details == nil {
		details = map[string]any{}
	}
	detailsJSON, err := json.Marshal(details) // map keys are sorted: deterministic
	if err != nil {
		return err
	}
	entry := Entry{
		At:    time.Now().UTC().Truncate(time.Microsecond), // Postgres keeps microseconds
		Event: e.Event, Decision: e.Decision, JTI: e.JTI, Subject: e.Subject, ClientID: e.ClientID,
		Actors: actorsJSON, Reason: e.Reason, Details: detailsJSON,
	}

	return pgx.BeginFunc(ctx, l.pool, func(tx pgx.Tx) error {
		// One writer at a time, so every entry links to the true previous one.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", lockID); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, "SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").Scan(&entry.PrevHash)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		entry.Hash, err = hashOf(entry)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx,
			`INSERT INTO audit_log (at, event, decision, jti, sub, client_id, actors, reason, details, prev_hash, hash)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			entry.At, entry.Event, entry.Decision, entry.JTI, entry.Subject, entry.ClientID,
			string(entry.Actors), entry.Reason, string(entry.Details), entry.PrevHash, entry.Hash)
		return err
	})
}

// hashOf computes an entry's hash from its content and PrevHash (not its ID).
func hashOf(e Entry) (string, error) {
	canonical, err := json.Marshal(struct {
		At       string          `json:"at"`
		Event    string          `json:"event"`
		Decision string          `json:"decision"`
		JTI      string          `json:"jti"`
		Subject  string          `json:"sub"`
		ClientID string          `json:"client_id"`
		Actors   json.RawMessage `json:"actors"`
		Reason   string          `json:"reason"`
		Details  json.RawMessage `json:"details"`
		PrevHash string          `json:"prev_hash"`
	}{e.At.UTC().Format(time.RFC3339Nano), e.Event, e.Decision, e.JTI, e.Subject, e.ClientID, e.Actors, e.Reason, e.Details, e.PrevHash})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

const selectColumns = "id, at, event, decision, jti, sub, client_id, actors, reason, details, prev_hash, hash"

func scan(row pgx.Row) (Entry, error) {
	var e Entry
	var actors, details string
	err := row.Scan(&e.ID, &e.At, &e.Event, &e.Decision, &e.JTI, &e.Subject, &e.ClientID, &actors, &e.Reason, &details, &e.PrevHash, &e.Hash)
	e.Actors, e.Details = json.RawMessage(actors), json.RawMessage(details)
	return e, err
}

// List returns the newest entries first, optionally only those for one jti.
func (l *Log) List(ctx context.Context, jti string, limit int) ([]Entry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	rows, err := l.pool.Query(ctx,
		"SELECT "+selectColumns+" FROM audit_log WHERE ($1 = '' OR jti = $1) ORDER BY id DESC LIMIT $2", jti, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Entry{}
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// VerifyResult is the outcome of checking the chain.
type VerifyResult struct {
	OK       bool   `json:"ok"`
	Entries  int    `json:"entries"`
	BrokenAt int64  `json:"broken_at,omitempty"` // ID of the first bad entry
	Problem  string `json:"problem,omitempty"`
}

// Verify recomputes every hash and link, oldest first.
func (l *Log) Verify(ctx context.Context) (VerifyResult, error) {
	rows, err := l.pool.Query(ctx, "SELECT "+selectColumns+" FROM audit_log ORDER BY id")
	if err != nil {
		return VerifyResult{}, err
	}
	defer rows.Close()
	res := VerifyResult{OK: true}
	prev := ""
	for rows.Next() {
		e, err := scan(rows)
		if err != nil {
			return VerifyResult{}, err
		}
		res.Entries++
		if e.PrevHash != prev {
			return VerifyResult{Entries: res.Entries, BrokenAt: e.ID, Problem: "link to the previous entry is broken (an entry was removed, reordered or edited)"}, nil
		}
		want, err := hashOf(e)
		if err != nil {
			return VerifyResult{}, err
		}
		if want != e.Hash {
			return VerifyResult{Entries: res.Entries, BrokenAt: e.ID, Problem: fmt.Sprintf("content does not match its hash (entry %d was edited)", e.ID)}, nil
		}
		prev = e.Hash
	}
	return res, rows.Err()
}
