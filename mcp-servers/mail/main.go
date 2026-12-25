// Command mail is the Mail MCP server: list_emails, read_email, draft_email
// and send_email over fake mail in Postgres, protected by Tessera tokens.
//
//	mail              run the server
//	mail healthcheck  probe /healthz on the local server (used by Docker HEALTHCHECK)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tessera-agent-id/tessera/mcp-servers/mail/internal/config"
	"github.com/tessera-agent-id/tessera/mcp-servers/mail/internal/policy"
	"github.com/tessera-agent-id/tessera/mcp-servers/mail/internal/server"
	"github.com/tessera-agent-id/tessera/mcp-servers/mail/internal/store"
	"github.com/tessera-agent-id/tessera/pkg/pgmigrate"
	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("mail server stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := openDB(ctx, cfg)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := store.Migrate(ctx, pool); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	st := store.New(pool)
	if cfg.Seed {
		if err := st.Seed(ctx); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		log.Info("demo mailboxes seeded")
	}

	engine, err := policy.LoadOPA(ctx, cfg.PolicyDir, log)
	if err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	log.Info("policy loaded", "dir", cfg.PolicyDir, "version", engine.Version())
	go engine.Watch(ctx, cfg.PolicyReload)

	validator, err := server.NewValidator(cfg.Issuer, cfg.Resource,
		tokencheck.NewRemoteJWKS(cfg.TesseraURL+"/.well-known/jwks.json"),
		&tokencheck.Introspection{URL: cfg.TesseraURL + "/introspect", Token: cfg.IntrospectionToken})
	if err != nil {
		return err
	}
	srv, err := server.New(server.Options{
		Resource: cfg.Resource, Issuer: cfg.Issuer, Validator: validator,
		Store: st, Policy: engine, Logger: log,
	})
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		// No WriteTimeout: MCP may hold a server-sent-events stream open.
		IdleTimeout: 60 * time.Second,
	}
	errc := make(chan error, 1)
	go func() {
		log.Info("mail server listening", "addr", cfg.Addr, "resource", cfg.Resource, "issuer", cfg.Issuer, "tessera", cfg.TesseraURL)
		errc <- httpSrv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	return httpSrv.Shutdown(shutCtx)
}

// openDB connects with search_path set to the Mail server's own schema,
// creating the schema on first start.
func openDB(ctx context.Context, cfg config.Config) (*pgxpool.Pool, error) {
	pc, err := pgxpool.ParseConfig(cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("DATABASE_URL: %w", err)
	}
	pc.ConnConfig.RuntimeParams["search_path"] = cfg.Schema
	pool, err := pgmigrate.OpenConfig(ctx, pc)
	if err != nil {
		return nil, err
	}
	// cfg.Schema is validated as a plain identifier in config.Load.
	if _, err := pool.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+cfg.Schema); err != nil {
		pool.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	return pool, nil
}

func healthcheck() int {
	addr := os.Getenv("MAIL_ADDR")
	if addr == "" {
		addr = ":9001"
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://127.0.0.1" + port(addr) + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

// port returns ":9001" from ":9001" or "0.0.0.0:9001".
func port(addr string) string {
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[i:]
		}
	}
	return ":" + addr
}
