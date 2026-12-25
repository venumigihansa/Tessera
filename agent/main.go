// Command agent is Tessera's demo AI agent: a chat app where an LLM reads
// and writes the user's email through the Mail MCP server, with delegated,
// scoped, revocable tokens from Tessera.
//
// Environment (defaults in brackets):
//
//	AGENT_ADDR           [:3000]
//	MAIL_MCP_URL         [http://localhost:9001/mcp]
//	TESSERA_URL          [http://localhost:8080] admin API, for first-run registration
//	TESSERA_ADMIN_TOKEN  required on first run (registers the agent)
//	AGENT_SPONSOR        [usr_carol] the person accountable for the agent
//	AGENT_SCOPE_CEILING  [mail:read mail:draft mail:send]
//	AGENT_STATE_FILE     [.agent-identity.json] agent ID + private key
//	AGENT_HOST_MAP       e.g. localhost:8080=tessera:8080 (inside Docker)
//	GEMINI_API_KEY       if unset, a scripted demo model is used
//	GEMINI_MODEL         [gemini-2.5-flash]
//	AGENT_MODEL          set to "scripted" to ignore GEMINI_API_KEY
package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tessera-agent-id/tessera/agent/internal/app"
	"github.com/tessera-agent-id/tessera/agent/internal/identity"
	"github.com/tessera-agent-id/tessera/agent/internal/llm"
	"github.com/tessera-agent-id/tessera/agent/internal/mcpmail"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	addr := env("AGENT_ADDR", ":3000")
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		resp, err := http.Get("http://127.0.0.1" + addr[strings.LastIndex(addr, ":"):] + "/healthz")
		if err != nil || resp.StatusCode != 200 {
			os.Exit(1)
		}
		return
	}
	if err := run(log, addr); err != nil {
		log.Error("agent failed", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, addr string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	hc := &http.Client{Timeout: 30 * time.Second, Transport: transport(env("AGENT_HOST_MAP", ""))}
	mailURL := env("MAIL_MCP_URL", "http://localhost:9001/mcp")

	// Discovery: from a bare 401 at the Mail server to Tessera's endpoints.
	var disc *mcpmail.Discovery
	var err error
	for i := 0; ; i++ {
		disc, err = mcpmail.Discover(ctx, hc, mailURL)
		if err == nil || i == 30 || ctx.Err() != nil {
			break
		}
		log.Info("waiting for the Mail server", "err", err)
		time.Sleep(2 * time.Second)
	}
	if err != nil {
		return err
	}
	for _, s := range disc.Steps {
		log.Info("discovery", "step", s)
	}

	id, created, err := identity.LoadOrRegister(ctx, hc, env("AGENT_STATE_FILE", ".agent-identity.json"), identity.Registration{
		TesseraURL: env("TESSERA_URL", "http://localhost:8080"),
		AdminToken: os.Getenv("TESSERA_ADMIN_TOKEN"),
		Name:       "mail-assistant-" + time.Now().UTC().Format("20060102-150405"),
		Sponsor:    env("AGENT_SPONSOR", "usr_carol"),
		Ceiling:    strings.Fields(env("AGENT_SCOPE_CEILING", "mail:read mail:draft mail:send")),
	})
	if err != nil {
		return err
	}
	log.Info("agent identity", "agent_id", id.ID, "newly_registered", created)

	var model llm.Model = llm.Scripted{}
	if key := os.Getenv("GEMINI_API_KEY"); key != "" && os.Getenv("AGENT_MODEL") != "scripted" {
		if model, err = llm.NewGemini(ctx, key, env("GEMINI_MODEL", "gemini-2.5-flash")); err != nil {
			return err
		}
	}
	log.Info("model", "name", model.Name())

	a := app.New(app.Config{
		MailEndpoint: mailURL,
		ClientID:     env("AGENT_CLIENT_ID", "agent-app"),
		RedirectURI:  env("AGENT_REDIRECT_URI", "http://localhost:3000/callback"),
		InitialScope: env("AGENT_INITIAL_SCOPE", "mail:read"),
		HTTP:         hc,
		Model:        model,
		Agent:        &identity.Agent{Identity: id, HTTP: hc, Issuer: disc.Issuer, TokenEndpoint: disc.TokenEndpoint},
		Discovery:    disc,
		Log:          log,
	})
	srv := &http.Server{Addr: addr, Handler: a.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("agent listening", "addr", addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// transport dials mapped host:ports elsewhere. Inside Docker the canonical
// URLs (http://localhost:8080, http://localhost:9001) name the host machine,
// so they're dialled as tessera:8080 and mail:9001 instead. URLs, Host
// headers and token audiences stay canonical.
func transport(hostMap string) http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	m := map[string]string{}
	for _, pair := range strings.Split(hostMap, ",") {
		if from, to, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
			m[from] = to
		}
	}
	if len(m) == 0 {
		return t
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if to, ok := m[addr]; ok {
			addr = to
		}
		return d.DialContext(ctx, network, addr)
	}
	return t
}
