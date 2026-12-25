//go:build attacks

package attacks

import (
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// TestRevocationTiming measures how long a revoked agent's delegated token
// keeps working at the real Mail server: revoke at Tessera, then poll the
// Mail server until it answers 401. Runs REVOCATION_RUNS times (default 100,
// 10 at a time) and reports p50/p95/max. Only runs when asked:
//
//	make revocation-timing
func TestRevocationTiming(t *testing.T) {
	if os.Getenv("REVOCATION_TIMING") == "" {
		t.Skip("set REVOCATION_TIMING=1 (make revocation-timing)")
	}
	runs := 100
	if n, _ := strconv.Atoi(os.Getenv("REVOCATION_RUNS")); n > 0 {
		runs = n
	}
	user := userToken(t)
	var mu sync.Mutex
	var took []time.Duration
	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	for i := 0; i < runs; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			a, at := agentToken(t, "mail:read")
			res := tokenExchange(t, user, at, mailResource, "")
			if r := mailCall(t, res.token, "list_emails", map[string]any{}); r.StatusCode != http.StatusOK {
				t.Errorf("before revoke: %d", r.StatusCode)
				return
			}
			resp := admin(t, http.MethodPost, "/admin/agents/"+a.id+"/revoke", nil)
			resp.Body.Close()
			start := time.Now()
			for {
				if r := mailCall(t, res.token, "list_emails", map[string]any{}); r.StatusCode == http.StatusUnauthorized {
					break
				}
				if time.Since(start) > 5*time.Second {
					t.Errorf("token still accepted 5s after revocation")
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			mu.Lock()
			took = append(took, time.Since(start))
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(took) == 0 {
		t.Fatal("no measurements")
	}
	slices.Sort(took)
	pct := func(p float64) time.Duration { return took[min(len(took)-1, int(float64(len(took))*p))] }
	t.Logf("revocation → Mail 401 over %d runs: p50 %v, p95 %v, max %v (introspection cache 1s)",
		len(took), pct(0.50).Round(time.Millisecond), pct(0.95).Round(time.Millisecond), took[len(took)-1].Round(time.Millisecond))
}
