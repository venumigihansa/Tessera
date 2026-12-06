package tokencheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// jwksServer serves whatever key set is currently stored and counts fetches.
type jwksServer struct {
	mu      sync.Mutex
	set     jose.JSONWebKeySet
	fetches atomic.Int32
	fail    atomic.Bool
}

func (s *jwksServer) setKeys(keys ...jose.JSONWebKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.set = jose.JSONWebKeySet{Keys: keys}
}

func (s *jwksServer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	s.fetches.Add(1)
	if s.fail.Load() {
		http.Error(w, "down", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = json.NewEncoder(w).Encode(s.set)
}

func ecJWK(t *testing.T, kid string) (jose.JSONWebKey, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jose.JSONWebKey{Key: &k.PublicKey, KeyID: kid, Algorithm: string(Algorithm), Use: "sig"}, k
}

func TestRemoteJWKS(t *testing.T) {
	ctx := context.Background()
	srv := &jwksServer{}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	jwk1, priv1 := ecJWK(t, "k1")
	srv.setKeys(jwk1)
	r := &RemoteJWKS{URL: ts.URL, MinRefresh: 50 * time.Millisecond}

	got, err := r.Key(ctx, "k1")
	if err != nil || !got.Equal(&priv1.PublicKey) {
		t.Fatalf("k1: %v", err)
	}
	if _, err := r.Key(ctx, "k1"); err != nil {
		t.Fatal(err)
	}
	if n := srv.fetches.Load(); n != 1 {
		t.Fatalf("cached key should not refetch, fetches=%d", n)
	}

	// Unknown kid right after a fetch: rate-limited, no new request.
	if _, err := r.Key(ctx, "k2"); err == nil {
		t.Fatal("unknown kid should fail")
	}
	if n := srv.fetches.Load(); n != 1 {
		t.Fatalf("unknown kid within MinRefresh must not refetch, fetches=%d", n)
	}

	// Key rotation: after MinRefresh, an unknown kid triggers a refetch.
	jwk2, priv2 := ecJWK(t, "k2")
	srv.setKeys(jwk1, jwk2)
	time.Sleep(60 * time.Millisecond)
	got, err = r.Key(ctx, "k2")
	if err != nil || !got.Equal(&priv2.PublicKey) {
		t.Fatalf("k2 after rotation: %v", err)
	}

	// Issuer outage: a known key is still served from cache.
	srv.fail.Store(true)
	r.MaxAge = time.Nanosecond // force staleness
	time.Sleep(60 * time.Millisecond)
	if _, err := r.Key(ctx, "k1"); err != nil {
		t.Fatalf("stale key should be served during outage: %v", err)
	}
	before := srv.fetches.Load()
	for range 5 {
		_, _ = r.Key(ctx, "k1")
	}
	if n := srv.fetches.Load(); n != before {
		t.Fatalf("failed fetches must also be rate-limited, got %d extra", n-before)
	}
}

func TestRemoteJWKSFiltersUnsuitableKeys(t *testing.T) {
	srv := &jwksServer{}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encKey, _ := ecJWK(t, "enc")
	encKey.Use = "enc"
	noKID, _ := ecJWK(t, "")

	srv.setKeys(
		jose.JSONWebKey{Key: &rsaKey.PublicKey, KeyID: "rsa", Algorithm: "RS256", Use: "sig"},
		jose.JSONWebKey{Key: &p384.PublicKey, KeyID: "p384", Use: "sig"},
		encKey,
		noKID,
	)
	r := NewRemoteJWKS(ts.URL)
	for _, kid := range []string{"rsa", "p384", "enc", ""} {
		if _, err := r.Key(context.Background(), kid); err == nil {
			t.Fatalf("key %q should have been filtered out", kid)
		}
	}
}
