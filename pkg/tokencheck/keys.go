package tokencheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// KeySource resolves an issuer's public signing key by kid.
type KeySource interface {
	Key(ctx context.Context, kid string) (*ecdsa.PublicKey, error)
}

var errUnknownKID = errors.New("unknown kid")

// StaticKeys is a fixed in-memory key set, keyed by kid. Useful for tests and
// for Tessera validating its own tokens.
type StaticKeys map[string]*ecdsa.PublicKey

func (s StaticKeys) Key(_ context.Context, kid string) (*ecdsa.PublicKey, error) {
	if k, ok := s[kid]; ok {
		return k, nil
	}
	return nil, errUnknownKID
}

// RemoteJWKS fetches and caches a JWKS document (e.g. Tessera's
// /.well-known/jwks.json). An unknown kid triggers a refetch so key rotation
// is picked up, rate-limited by MinRefresh so forged kids can't cause a
// request flood.
type RemoteJWKS struct {
	URL    string
	Client *http.Client
	// MaxAge is how long a fetched key set is trusted. Default 10m.
	MaxAge time.Duration
	// MinRefresh is the minimum gap between fetches. Default 30s.
	MinRefresh time.Duration

	mu          sync.Mutex
	keys        map[string]*ecdsa.PublicKey
	fetchedAt   time.Time // last successful fetch
	lastAttempt time.Time // last fetch attempt, successful or not
}

// NewRemoteJWKS returns a RemoteJWKS for url with default settings.
func NewRemoteJWKS(url string) *RemoteJWKS {
	return &RemoteJWKS{URL: url}
}

func (r *RemoteJWKS) Key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	maxAge, minRefresh := r.MaxAge, r.MinRefresh
	if maxAge == 0 {
		maxAge = 10 * time.Minute
	}
	if minRefresh == 0 {
		minRefresh = 30 * time.Second
	}

	k, ok := r.keys[kid]
	if ok && time.Since(r.fetchedAt) < maxAge {
		return k, nil
	}
	if !r.lastAttempt.IsZero() && time.Since(r.lastAttempt) < minRefresh {
		if ok {
			return k, nil
		}
		return nil, errUnknownKID
	}

	r.lastAttempt = time.Now()
	if err := r.refresh(ctx); err != nil {
		if ok { // serve a stale key rather than fail closed on a transient outage
			return k, nil
		}
		return nil, err
	}
	if k, ok := r.keys[kid]; ok {
		return k, nil
	}
	return nil, errUnknownKID
}

func (r *RemoteJWKS) refresh(ctx context.Context) error {
	client := r.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch jwks: %s", resp.Status)
	}

	var set jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return fmt.Errorf("decode jwks: %w", err)
	}

	keys := make(map[string]*ecdsa.PublicKey, len(set.Keys))
	for _, jwk := range set.Keys {
		if jwk.KeyID == "" || (jwk.Use != "" && jwk.Use != "sig") ||
			(jwk.Algorithm != "" && jwk.Algorithm != string(Algorithm)) {
			continue
		}
		pub, ok := jwk.Key.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() {
			continue
		}
		keys[jwk.KeyID] = pub
	}
	r.keys = keys
	r.fetchedAt = time.Now()
	return nil
}
