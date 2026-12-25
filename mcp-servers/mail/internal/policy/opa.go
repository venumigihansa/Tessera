package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"
)

// Query is the rule the Mail server asks OPA for. It must produce
// {"allow": bool, "reason": string}.
const Query = "data.tessera.mail.decision"

// OPA evaluates the Rego files in a directory. Load it with LoadOPA; call
// Watch to pick up edits without a restart.
type OPA struct {
	dir string
	log *slog.Logger

	mu      sync.RWMutex
	query   rego.PreparedEvalQuery
	version string
	hash    string // of the files currently loaded (or last failed to load)
}

// LoadOPA compiles the policy in dir. With no valid policy the Mail server
// must not start, so this returns an error rather than an allow-all engine.
func LoadOPA(ctx context.Context, dir string, log *slog.Logger) (*OPA, error) {
	if log == nil {
		log = slog.Default()
	}
	o := &OPA{dir: dir, log: log}
	if _, err := o.Reload(ctx); err != nil {
		return nil, err
	}
	return o, nil
}

func (o *OPA) Version() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.version
}

// Reload re-reads the policy files. If they changed, they are compiled and
// swapped in; if they don't compile, the previous policy stays active.
func (o *OPA) Reload(ctx context.Context) (changed bool, err error) {
	files, hash, err := readPolicy(o.dir)
	if err != nil {
		return false, err
	}
	o.mu.RLock()
	same := hash == o.hash
	o.mu.RUnlock()
	if same {
		return false, nil
	}

	opts := []func(*rego.Rego){rego.Query(Query)}
	for _, f := range files {
		opts = append(opts, rego.Module(f.name, f.content))
	}
	q, err := rego.New(opts...).PrepareForEval(ctx)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.hash = hash // don't retry a broken version every tick
	if err != nil {
		return false, fmt.Errorf("policy %s does not compile (keeping version %q): %w", short(hash), o.version, err)
	}
	o.query, o.version = q, short(hash)
	return true, nil
}

// Watch reloads the policy every interval until ctx ends. This is polling,
// not file events, so it also works on Docker bind mounts.
func (o *OPA) Watch(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			changed, err := o.Reload(ctx)
			if err != nil {
				o.log.Error("policy reload failed", "err", err)
			} else if changed {
				o.log.Warn("policy reloaded", "version", o.Version())
			}
		}
	}
}

// Decide evaluates the policy. Anything other than a well-formed decision is
// an error, and the Mail server refuses the call (fail closed).
func (o *OPA) Decide(ctx context.Context, in Input) (Decision, error) {
	o.mu.RLock()
	q, version := o.query, o.version
	o.mu.RUnlock()

	// Plain JSON types only, exactly as a Rego author would expect.
	var input map[string]any
	if b, err := json.Marshal(in); err != nil {
		return Decision{}, err
	} else if err := json.Unmarshal(b, &input); err != nil {
		return Decision{}, err
	}
	for _, k := range []string{"act", "scope"} {
		if input[k] == nil {
			input[k] = []any{}
		}
	}
	for _, k := range []string{"args", "context"} {
		if input[k] == nil {
			input[k] = map[string]any{}
		}
	}

	rs, err := q.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return Decision{Version: version}, fmt.Errorf("policy %s: %w", version, err)
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return Decision{Version: version}, fmt.Errorf("policy %s: %s is undefined", version, Query)
	}
	m, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return Decision{Version: version}, fmt.Errorf("policy %s: %s is not an object", version, Query)
	}
	allow, ok1 := m["allow"].(bool)
	reason, ok2 := m["reason"].(string)
	if !ok1 || !ok2 {
		return Decision{Version: version}, fmt.Errorf("policy %s: decision needs allow (bool) and reason (string)", version)
	}
	return Decision{Allow: allow, Reason: reason, Version: version}, nil
}

type policyFile struct {
	name, content string
}

// readPolicy reads dir/*.rego (not *_test.rego), sorted, and hashes them.
func readPolicy(dir string) ([]policyFile, string, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.rego"))
	if err != nil {
		return nil, "", err
	}
	sort.Strings(paths)
	var files []policyFile
	h := sha256.New()
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.rego") {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, "", err
		}
		name := filepath.Base(p)
		files = append(files, policyFile{name, string(b)})
		fmt.Fprintf(h, "%s\x00%d\x00", name, len(b))
		h.Write(b)
	}
	if len(files) == 0 {
		return nil, "", errors.New("no policy files (*.rego) in " + dir)
	}
	return files, hex.EncodeToString(h.Sum(nil)), nil
}

// short is the version shown in logs: the first 12 hex digits of the hash.
func short(hash string) string {
	return "sha256:" + hash[:12]
}
