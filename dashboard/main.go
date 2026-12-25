// Command dashboard is the Phase 5 demo dashboard: the agents Tessera knows
// (sponsor, status, expiry) with Revoke and Offboard buttons, and a live
// feed that joins Tessera's audit log with the Mail server's decision log on
// the token's jti: token issued → tool called → allowed/denied.
//
// It reads both logs straight from Postgres (read-only queries) and makes
// changes only through Tessera's admin API, so every action is audited.
//
// Environment: DASHBOARD_ADDR [:3001], DATABASE_URL, TESSERA_URL
// [http://localhost:8080], TESSERA_ADMIN_TOKEN.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed index.html
var static embed.FS

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

type dashboard struct {
	db         *pgxpool.Pool
	hc         *http.Client
	tesseraURL string
	adminToken string
	log        *slog.Logger
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	addr := env("DASHBOARD_ADDR", ":3001")
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		resp, err := http.Get("http://127.0.0.1" + addr[strings.LastIndex(addr, ":"):] + "/healthz")
		if err != nil || resp.StatusCode != 200 {
			os.Exit(1)
		}
		return
	}
	if err := run(log, addr); err != nil {
		log.Error("dashboard failed", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, addr string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	d := &dashboard{db: pool, hc: &http.Client{Timeout: 10 * time.Second}, log: log,
		tesseraURL: env("TESSERA_URL", "http://localhost:8080"), adminToken: os.Getenv("TESSERA_ADMIN_TOKEN")}
	srv := &http.Server{Addr: addr, Handler: d.routes(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("dashboard listening", "addr", addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (d *dashboard) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		b, _ := static.ReadFile("index.html")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /api/agents", d.handleAgents)
	mux.HandleFunc("GET /api/feed", d.handleFeed)
	mux.HandleFunc("POST /api/agents/{id}/revoke", d.action("/admin/agents/%s/revoke"))
	mux.HandleFunc("POST /api/users/{id}/offboard", d.action("/admin/users/%s/offboard"))
	return http.NewCrossOriginProtection().Handler(mux)
}

// admin calls Tessera's admin API.
func (d *dashboard) admin(ctx context.Context, method, path string, out any) (int, error) {
	req, _ := http.NewRequestWithContext(ctx, method, d.tesseraURL+path, nil)
	req.Header.Set("Authorization", "Bearer "+d.adminToken)
	resp, err := d.hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("%s %s: %s %s", method, path, resp.Status, body)
	}
	if out != nil {
		return resp.StatusCode, json.Unmarshal(body, out)
	}
	return resp.StatusCode, nil
}

type agentRow struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Sponsor         string     `json:"sponsor"`
	SponsorName     string     `json:"sponsor_name"`
	SponsorActive   bool       `json:"sponsor_active"`
	Status          string     `json:"status"`
	ScopeCeiling    []string   `json:"scope_ceiling"`
	ExpiresAt       time.Time  `json:"expires_at"`
	TokensRevokedAt *time.Time `json:"tokens_revoked_at,omitempty"`
	Usable          bool       `json:"usable"`
	Why             string     `json:"why,omitempty"`
}

func (d *dashboard) handleAgents(w http.ResponseWriter, r *http.Request) {
	var agents struct{ Agents []agentRow }
	var users struct {
		Users []struct {
			ID           string     `json:"id"`
			DisplayName  string     `json:"display_name"`
			OffboardedAt *time.Time `json:"offboarded_at"`
		}
	}
	if _, err := d.admin(r.Context(), http.MethodGet, "/admin/agents", &agents); err != nil {
		d.fail(w, err)
		return
	}
	if _, err := d.admin(r.Context(), http.MethodGet, "/admin/users", &users); err != nil {
		d.fail(w, err)
		return
	}
	type userInfo struct {
		name   string
		active bool
	}
	byID := map[string]userInfo{}
	for _, u := range users.Users {
		byID[u.ID] = userInfo{u.DisplayName, u.OffboardedAt == nil}
	}
	now := time.Now()
	for i := range agents.Agents {
		a := &agents.Agents[i]
		u := byID[a.Sponsor]
		a.SponsorName, a.SponsorActive = u.name, u.active
		switch {
		case a.Status != "active":
			a.Why = a.Status
		case a.Sponsor == "" || !u.active:
			a.Why = "sponsor offboarded"
		case !now.Before(a.ExpiresAt):
			a.Why = "expired"
		default:
			a.Usable = true
		}
	}
	writeJSON(w, map[string]any{"agents": agents.Agents, "users": users.Users})
}

type decision struct {
	At            time.Time `json:"at"`
	Tool          string    `json:"tool"`
	Decision      string    `json:"decision"`
	Reason        string    `json:"reason"`
	PolicyVersion string    `json:"policy_version"`
}

type chain struct {
	At        time.Time  `json:"at"`
	JTI       string     `json:"jti"`
	Sub       string     `json:"sub"`
	ClientID  string     `json:"client_id"`
	Actors    string     `json:"actors"`
	Scope     string     `json:"scope"`
	Aud       string     `json:"aud"`
	Decisions []decision `json:"decisions"`
}

type event struct {
	At       time.Time `json:"at"`
	Source   string    `json:"source"`
	Event    string    `json:"event"`
	Decision string    `json:"decision"`
	JTI      string    `json:"jti"`
	Sub      string    `json:"sub"`
	ClientID string    `json:"client_id"`
	Reason   string    `json:"reason"`
	Tool     string    `json:"tool"`
}

// Delegated tokens (token.exchanged) and what was done with each, joined on jti.
const chainsSQL = `
SELECT a.at, a.jti, a.sub, a.client_id, a.actors, a.reason, COALESCE(a.details::jsonb->>'aud', ''),
       COALESCE(json_agg(json_build_object('at', d.at, 'tool', d.tool, 'decision', d.decision,
                'reason', d.reason, 'policy_version', d.policy_version) ORDER BY d.id)
                FILTER (WHERE d.id IS NOT NULL), '[]')
FROM (SELECT * FROM audit_log WHERE event = 'token.exchanged' AND jti <> '' ORDER BY id DESC LIMIT 20) a
LEFT JOIN mail.decisions d ON d.jti = a.jti
GROUP BY a.id, a.at, a.jti, a.sub, a.client_id, a.actors, a.reason, a.details
ORDER BY a.id DESC`

// Both logs as one timeline.
const eventsSQL = `
(SELECT at, 'tessera' AS source, event, decision, jti, sub, client_id, reason, '' AS tool
   FROM audit_log ORDER BY id DESC LIMIT 60)
UNION ALL
(SELECT at, 'mail', 'tool.call', decision, jti, sub, client_id, reason, tool
   FROM mail.decisions ORDER BY id DESC LIMIT 60)
ORDER BY at DESC LIMIT 80`

func (d *dashboard) handleFeed(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, err := d.db.Query(ctx, chainsSQL)
	if err != nil {
		d.fail(w, err)
		return
	}
	chains, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (chain, error) {
		var c chain
		var decisions []byte
		err := row.Scan(&c.At, &c.JTI, &c.Sub, &c.ClientID, &c.Actors, &c.Scope, &c.Aud, &decisions)
		if err == nil {
			err = json.Unmarshal(decisions, &c.Decisions)
		}
		return c, err
	})
	if err != nil {
		d.fail(w, err)
		return
	}
	rows, err = d.db.Query(ctx, eventsSQL)
	if err != nil {
		d.fail(w, err)
		return
	}
	events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[event])
	if err != nil {
		d.fail(w, err)
		return
	}
	writeJSON(w, map[string]any{"chains": chains, "events": events})
}

// action forwards a button press to Tessera's admin API.
func (d *dashboard) action(pathFmt string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		path := fmt.Sprintf(pathFmt, r.PathValue("id"))
		var out any
		status, err := d.admin(r.Context(), http.MethodPost, path, &out)
		if err != nil {
			d.log.Warn("admin action failed", "path", path, "err", err)
			writeJSONStatus(w, max(status, http.StatusBadGateway), map[string]string{"error": err.Error()})
			return
		}
		d.log.Info("admin action", "path", path)
		writeJSON(w, out)
	}
}

func (d *dashboard) fail(w http.ResponseWriter, err error) {
	d.log.Error("dashboard request failed", "err", err)
	writeJSONStatus(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
}

func writeJSON(w http.ResponseWriter, v any) { writeJSONStatus(w, http.StatusOK, v) }

func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
