// Package config loads Tessera's runtime configuration from the environment.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

type Config struct {
	// Addr is the listen address for the HTTP server, e.g. ":8080".
	Addr string
	// Issuer is Tessera's public base URL. It is the iss claim in every token
	// and the "issuer" in discovery metadata, so it must be exactly the URL
	// clients use to reach Tessera.
	Issuer string
	// DatabaseURL is a Postgres connection string (pgx format).
	DatabaseURL string
	// AdminToken guards the /admin API. Empty disables it.
	AdminToken string
	// Resources are the resource servers (e.g. the Mail MCP server) that
	// user tokens may be issued for, from TESSERA_RESOURCES (comma-separated).
	Resources []string
	// DevSeed creates test users and clients at startup (TESSERA_DEV_SEED=true).
	DevSeed bool
	// IntrospectionToken is the bearer credential resource servers present at
	// /introspect (TESSERA_INTROSPECTION_TOKEN). Empty disables introspection.
	IntrospectionToken string
	// ShutdownTimeout bounds graceful shutdown.
	ShutdownTimeout time.Duration
}

func Load() (Config, error) {
	c := Config{
		Addr:               getenv("TESSERA_ADDR", ":8080"),
		Issuer:             strings.TrimRight(getenv("TESSERA_ISSUER", "http://localhost:8080"), "/"),
		DatabaseURL:        os.Getenv("DATABASE_URL"),
		AdminToken:         os.Getenv("TESSERA_ADMIN_TOKEN"),
		DevSeed:            os.Getenv("TESSERA_DEV_SEED") == "true",
		IntrospectionToken: os.Getenv("TESSERA_INTROSPECTION_TOKEN"),
		ShutdownTimeout:    10 * time.Second,
	}
	if c.DatabaseURL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}
	if err := validateIssuer(c.Issuer); err != nil {
		return Config{}, err
	}
	for _, r := range strings.Split(getenv("TESSERA_RESOURCES", "http://localhost:9001"), ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		// RFC 8707 §2: an absolute URI without a fragment.
		if u, err := url.Parse(r); err != nil || !u.IsAbs() || u.Host == "" || u.Fragment != "" {
			return Config{}, fmt.Errorf("TESSERA_RESOURCES entry %q must be an absolute URL without a fragment", r)
		}
		c.Resources = append(c.Resources, r)
	}
	return c, nil
}

// validateIssuer applies RFC 8414 §2: the issuer is an http(s) URL with no
// query or fragment.
func validateIssuer(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") ||
		u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("TESSERA_ISSUER %q must be an http(s) URL with no query or fragment", s)
	}
	return nil
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
