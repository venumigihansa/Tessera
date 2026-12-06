// Command tessera runs the Tessera Agent ID service.
//
// Usage:
//
//	tessera              start the server
//	tessera healthcheck  probe /healthz on the local server (used by Docker HEALTHCHECK)
//	tessera audit verify check the audit log's hash chain (exit 1 if broken)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tessera-agent-id/tessera/tessera/internal/agents"
	"github.com/tessera-agent-id/tessera/tessera/internal/audit"
	"github.com/tessera-agent-id/tessera/tessera/internal/authcode"
	"github.com/tessera-agent-id/tessera/tessera/internal/clientauth"
	"github.com/tessera-agent-id/tessera/tessera/internal/clients"
	"github.com/tessera-agent-id/tessera/tessera/internal/config"
	"github.com/tessera-agent-id/tessera/tessera/internal/consent"
	"github.com/tessera-agent-id/tessera/tessera/internal/db"
	"github.com/tessera-agent-id/tessera/tessera/internal/keys"
	"github.com/tessera-agent-id/tessera/tessera/internal/revocation"
	"github.com/tessera-agent-id/tessera/tessera/internal/seed"
	"github.com/tessera-agent-id/tessera/tessera/internal/server"
	"github.com/tessera-agent-id/tessera/tessera/internal/session"
	"github.com/tessera-agent-id/tessera/tessera/internal/token"
	"github.com/tessera-agent-id/tessera/tessera/internal/users"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(healthcheck())
	}
	if len(os.Args) > 2 && os.Args[1] == "audit" && os.Args[2] == "verify" {
		os.Exit(auditVerify())
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("tessera exited", "err", err)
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

	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	if err := db.Migrate(ctx, pool); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	keySet, err := keys.LoadOrCreate(ctx, pool)
	if err != nil {
		return err
	}
	log.Info("signing key loaded", "kid", keySet.Active.KID, "issuer", cfg.Issuer)

	issuer, err := token.NewIssuer(cfg.Issuer, keySet.Active)
	if err != nil {
		return err
	}
	agentStore := agents.NewStore(pool)
	verifier := clientauth.New(clientauth.Config{
		Agents:    agentStore,
		Replay:    clientauth.NewPGReplayStore(pool),
		Audiences: []string{cfg.Issuer, cfg.Issuer + "/token"},
	})
	if cfg.AdminToken == "" {
		log.Warn("TESSERA_ADMIN_TOKEN not set; admin API disabled")
	}

	userStore, clientStore := users.NewStore(pool), clients.NewStore(pool)
	if cfg.DevSeed {
		if err := seed.Run(ctx, userStore, clientStore); err != nil {
			return err
		}
		log.Warn("development seed data loaded (TESSERA_DEV_SEED=true): test users and clients exist")
	}

	srv := &http.Server{
		Addr: cfg.Addr,
		Handler: server.New(server.Options{
			DB:         pool,
			Keys:       keySet,
			Issuer:     cfg.Issuer,
			Agents:     agentStore,
			Tokens:     issuer,
			ClientAuth: verifier,
			AdminToken: cfg.AdminToken,
			Users:      userStore,
			Clients:    clientStore,
			Sessions:   session.NewStore(pool),
			Consents:   consent.NewStore(pool),
			Codes:      authcode.NewStore(pool),
			Resources:  cfg.Resources,
			DevMode:    cfg.DevSeed,

			Revocations:        revocation.NewStore(pool),
			Audit:              audit.New(pool),
			IntrospectionToken: cfg.IntrospectionToken,

			Log: log,
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("tessera listening", "addr", cfg.Addr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	case <-ctx.Done():
	}

	log.Info("shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
	defer cancel()
	return srv.Shutdown(shutCtx)
}

// auditVerify recomputes the audit log's hash chain.
func auditVerify() int {
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		fmt.Fprintln(os.Stderr, "DATABASE_URL is required")
		return 2
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer pool.Close()
	res, err := audit.New(pool).Verify(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if !res.OK {
		fmt.Printf("audit chain BROKEN at entry %d: %s (%d entries checked)\n", res.BrokenAt, res.Problem, res.Entries)
		return 1
	}
	fmt.Printf("audit chain verified: %d entries, no tampering detected\n", res.Entries)
	return 0
}

func healthcheck() int {
	addr := os.Getenv("TESSERA_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "unhealthy:", resp.Status)
		return 1
	}
	return 0
}
