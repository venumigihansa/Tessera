// Package config loads the Mail MCP server's configuration from the environment.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type Config struct {
	// Addr is the listen address, e.g. ":9001".
	Addr string
	// Resource is this server's canonical URL (RFC 8707 / RFC 9728). Tokens
	// must carry it as aud; it must match an entry of Tessera's TESSERA_RESOURCES.
	Resource string
	// Issuer is Tessera's issuer URL: the expected iss, and the authorization
	// server advertised in the protected resource metadata.
	Issuer string
	// TesseraURL is where this server reaches Tessera for the JWKS and
	// introspection. Defaults to Issuer; differs inside Docker (http://tessera:8080).
	TesseraURL string
	// IntrospectionToken is the bearer credential for Tessera's /introspect.
	IntrospectionToken string
	// DatabaseURL is a Postgres connection string; Schema is the schema the
	// Mail server keeps its tables in (its own, separate from Tessera's).
	DatabaseURL string
	Schema      string
	// Seed creates the demo mailboxes and emails (MAIL_SEED=true).
	Seed bool
	// PolicyDir holds the Rego policy (MAIL_POLICY_DIR, default "policies");
	// it is re-read every PolicyReload (MAIL_POLICY_RELOAD, default 1s).
	PolicyDir    string
	PolicyReload time.Duration
	// ShutdownTimeout bounds graceful shutdown.
	ShutdownTimeout time.Duration
}

var identifier = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func Load() (Config, error) {
	c := Config{
		Addr:               getenv("MAIL_ADDR", ":9001"),
		Resource:           strings.TrimRight(getenv("MAIL_RESOURCE", "http://localhost:9001"), "/"),
		Issuer:             strings.TrimRight(getenv("TESSERA_ISSUER", "http://localhost:8080"), "/"),
		IntrospectionToken: os.Getenv("TESSERA_INTROSPECTION_TOKEN"),
		DatabaseURL:        os.Getenv("DATABASE_URL"),
		Schema:             getenv("MAIL_DB_SCHEMA", "mail"),
		Seed:               os.Getenv("MAIL_SEED") == "true",
		PolicyDir:          getenv("MAIL_POLICY_DIR", "policies"),
		ShutdownTimeout:    10 * time.Second,
	}
	c.TesseraURL = strings.TrimRight(getenv("TESSERA_URL", c.Issuer), "/")
	reload, err := time.ParseDuration(getenv("MAIL_POLICY_RELOAD", "1s"))
	if err != nil || reload < 100*time.Millisecond {
		return Config{}, fmt.Errorf("MAIL_POLICY_RELOAD must be a duration of at least 100ms")
	}
	c.PolicyReload = reload
	switch {
	case c.DatabaseURL == "":
		return Config{}, errors.New("DATABASE_URL is required")
	case c.IntrospectionToken == "":
		// Without introspection a revoked token would keep working: refuse to start.
		return Config{}, errors.New("TESSERA_INTROSPECTION_TOKEN is required")
	case !identifier.MatchString(c.Schema):
		return Config{}, fmt.Errorf("MAIL_DB_SCHEMA %q is not a valid schema name", c.Schema)
	}
	for name, v := range map[string]string{"MAIL_RESOURCE": c.Resource, "TESSERA_ISSUER": c.Issuer, "TESSERA_URL": c.TesseraURL} {
		u, err := url.Parse(v)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.RawQuery != "" || u.Fragment != "" {
			return Config{}, fmt.Errorf("%s %q must be an http(s) URL with no query or fragment", name, v)
		}
	}
	return c, nil
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
