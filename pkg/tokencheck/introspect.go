package tokencheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// RevocationChecker reports whether a locally valid token is still active.
type RevocationChecker interface {
	Active(ctx context.Context, raw, jti string) (bool, error)
}

// Introspection checks revocation by asking the issuer (RFC 7662). Answers
// are cached per jti: "active" for CacheTTL (default 1s, so a revocation is
// noticed within about a second), "inactive" for a minute (revocation is
// permanent). Errors are not cached and fail closed.
type Introspection struct {
	URL    string // the issuer's introspection endpoint
	Token  string // bearer credential for the endpoint
	Client *http.Client
	// CacheTTL is how long an "active" answer is trusted. Default 1s.
	CacheTTL time.Duration

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	active bool
	until  time.Time
}

func (i *Introspection) Active(ctx context.Context, raw, jti string) (bool, error) {
	now := time.Now()
	i.mu.Lock()
	if e, ok := i.cache[jti]; ok && now.Before(e.until) {
		i.mu.Unlock()
		return e.active, nil
	}
	i.mu.Unlock()

	active, err := i.ask(ctx, raw)
	if err != nil {
		return false, err
	}

	ttl := i.CacheTTL
	if ttl == 0 {
		ttl = time.Second
	}
	if !active {
		ttl = time.Minute
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.cache == nil || len(i.cache) > 10_000 {
		i.cache = map[string]cacheEntry{} // crude bound on memory
	}
	i.cache[jti] = cacheEntry{active: active, until: now.Add(ttl)}
	return active, nil
}

func (i *Introspection) ask(ctx context.Context, raw string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.URL,
		strings.NewReader(url.Values{"token": {raw}, "token_type_hint": {"access_token"}}.Encode()))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+i.Token)
	hc := i.Client
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return false, fmt.Errorf("introspect: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("introspect: %s", resp.Status)
	}
	var body struct {
		Active bool `json:"active"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return false, fmt.Errorf("introspect: %w", err)
	}
	return body.Active, nil
}
