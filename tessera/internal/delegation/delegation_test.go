package delegation

import (
	"errors"
	"slices"
	"testing"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
)

func chain(subs ...string) *tokencheck.Actor {
	var a *tokencheck.Actor
	for i := len(subs) - 1; i >= 0; i-- {
		a = &tokencheck.Actor{Sub: subs[i], Act: a}
	}
	return a
}

// Scope overlap: agent ceiling ∩ subject scopes ∩ consent ∩ requested.
func TestScopeOverlap(t *testing.T) {
	all := []string{"mail:read", "mail:draft", "mail:send", "mail:send:external"}
	tests := []struct {
		name      string
		agent     []string
		subject   []string
		consent   []string
		requested []string
		want      []string
		wantErr   error
	}{
		{"everything allowed, nothing requested -> all of it", all, all, all, nil, all, nil},
		{"agent ceiling limits", []string{"mail:read"}, all, all, nil, []string{"mail:read"}, nil},
		{"subject token limits", all, []string{"mail:read", "mail:draft"}, all, nil, []string{"mail:read", "mail:draft"}, nil},
		{"consent limits", all, all, []string{"mail:draft"}, nil, []string{"mail:draft"}, nil},
		{"three-way overlap", []string{"mail:read", "mail:send"}, []string{"mail:read", "mail:send", "mail:draft"}, []string{"mail:send", "mail:draft"}, nil, []string{"mail:send"}, nil},
		{"request a subset", all, all, all, []string{"mail:read"}, []string{"mail:read"}, nil},
		{"request exactly the overlap", []string{"mail:read", "mail:send"}, all, all, []string{"mail:send", "mail:read"}, []string{"mail:send", "mail:read"}, nil},

		{"request beyond agent ceiling", []string{"mail:read"}, all, all, []string{"mail:send"}, nil, ErrEscalation},
		{"request beyond consent", all, all, []string{"mail:read"}, []string{"mail:read", "mail:send"}, nil, ErrEscalation},
		{"request beyond subject token", all, []string{"mail:read"}, all, []string{"mail:send:external"}, nil, ErrEscalation},
		{"request unknown scope", all, all, all, []string{"admin"}, nil, ErrEscalation},
		{"prefix is not a match", []string{"mail:send"}, all, all, []string{"mail:send:external"}, nil, ErrEscalation},
		{"empty overlap", []string{"mail:read"}, []string{"mail:send"}, all, nil, nil, ErrNoScopes},
		{"no consent at all", all, all, nil, nil, nil, ErrNoScopes},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := Decide(Input{AgentID: "agt_a", AgentScopes: tt.agent, SubjectScopes: tt.subject, Consent: tt.consent, Requested: tt.requested})
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("want %v, got %v (scopes %q)", tt.wantErr, err, d.Scopes)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(d.Scopes, tt.want) {
				t.Fatalf("scopes = %q, want %q", d.Scopes, tt.want)
			}
		})
	}
}

// Chain rules: act nesting, depth cap, no repeated agent.
func TestChainRules(t *testing.T) {
	scopes := []string{"mail:read"}
	in := func(agent string, subjectAct *tokencheck.Actor) Input {
		return Input{AgentID: agent, AgentScopes: scopes, SubjectScopes: scopes, Consent: scopes, SubjectAct: subjectAct}
	}

	d, err := Decide(in("agt_a", nil))
	if err != nil || !slices.Equal(d.Act.Chain(), []string{"agt_a"}) {
		t.Fatalf("first hop: %v %v", d.Act.Chain(), err)
	}
	d, err = Decide(in("agt_b", chain("agt_a")))
	if err != nil || !slices.Equal(d.Act.Chain(), []string{"agt_b", "agt_a"}) {
		t.Fatalf("second hop: newest actor must be outermost: %v %v", d.Act.Chain(), err)
	}
	d, err = Decide(in("agt_c", chain("agt_b", "agt_a")))
	if err != nil || d.Act.Depth() != 3 {
		t.Fatalf("third hop (depth 3) is allowed: %v", err)
	}
	if _, err := Decide(in("agt_d", chain("agt_c", "agt_b", "agt_a"))); !errors.Is(err, ErrChainTooDeep) {
		t.Fatalf("fourth hop: want ErrChainTooDeep, got %v", err)
	}
	if _, err := Decide(in("agt_a", chain("agt_b", "agt_a"))); !errors.Is(err, ErrActorInChain) {
		t.Fatalf("repeated agent: want ErrActorInChain, got %v", err)
	}
	if _, err := Decide(in("agt_a", chain("agt_a"))); !errors.Is(err, ErrActorInChain) {
		t.Fatalf("self re-delegation: want ErrActorInChain, got %v", err)
	}
}

// Phase 1d "done when": a sub-agent trying to escalate is denied.
// Agent A holds a token for mail:read; sub-agent B has a broad ceiling and
// asks for mail:send. B may only ever get a subset of what A had.
func TestSubAgentCannotEscalate(t *testing.T) {
	broad := []string{"mail:read", "mail:draft", "mail:send", "mail:send:external"}
	aToken := []string{"mail:read"} // what A's delegated token carries

	_, err := Decide(Input{
		AgentID: "agt_b", AgentScopes: broad,
		SubjectScopes: aToken, SubjectAct: chain("agt_a"),
		Consent: aToken, Requested: []string{"mail:read", "mail:send"},
	})
	if !errors.Is(err, ErrEscalation) {
		t.Fatalf("want ErrEscalation, got %v", err)
	}

	// Without asking explicitly, B gets only what A had, never more.
	d, err := Decide(Input{AgentID: "agt_b", AgentScopes: broad, SubjectScopes: aToken, SubjectAct: chain("agt_a"), Consent: aToken})
	if err != nil || !slices.Equal(d.Scopes, aToken) {
		t.Fatalf("got %q, %v; want exactly %q", d.Scopes, err, aToken)
	}
}

// Permissions only shrink along a chain, whatever each agent's ceiling is.
func TestPermissionsOnlyShrink(t *testing.T) {
	all := []string{"mail:read", "mail:draft", "mail:send", "mail:send:external"}
	ceilings := [][]string{all, {"mail:read", "mail:draft"}, all} // A, B, C
	current := all
	var act *tokencheck.Actor
	for i, agent := range []string{"agt_a", "agt_b", "agt_c"} {
		d, err := Decide(Input{AgentID: agent, AgentScopes: ceilings[i], SubjectScopes: current, SubjectAct: act, Consent: all})
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range d.Scopes {
			if !slices.Contains(current, s) {
				t.Fatalf("hop %d gained %q", i+1, s)
			}
		}
		current, act = d.Scopes, d.Act
	}
	if !slices.Equal(current, []string{"mail:read", "mail:draft"}) {
		t.Fatalf("C must be limited by B's narrower ceiling, got %q", current)
	}
}
