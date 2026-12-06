// Package delegation decides what a delegated token may contain (RFC 8693
// token exchange). It is pure logic with no I/O, so the rules can be tested
// exhaustively:
//
//   - scopes = agent ceiling ∩ subject token's scopes ∩ user consent ∩ requested
//   - asking for anything outside that is denied, never silently trimmed
//   - each exchange adds the agent to the act chain; permissions can only
//     shrink along the chain, and it is at most tokencheck.MaxChainDepth long
//   - an agent may appear in a chain only once
package delegation

import (
	"errors"
	"fmt"
	"slices"

	"github.com/tessera-agent-id/tessera/pkg/tokencheck"
	"github.com/tessera-agent-id/tessera/tessera/internal/scope"
)

var (
	ErrEscalation   = errors.New("requested scope exceeds what may be delegated")
	ErrNoScopes     = errors.New("nothing may be delegated")
	ErrChainTooDeep = errors.New("delegation chain too deep")
	ErrActorInChain = errors.New("agent is already in the delegation chain")
)

// Input describes one exchange.
type Input struct {
	AgentID       string            // the agent asking (the new actor)
	AgentScopes   []string          // agent ceiling ∩ the agent token's scopes
	SubjectScopes []string          // scopes of the subject token
	SubjectAct    *tokencheck.Actor // the subject token's chain (nil for a user's own token)
	Consent       []string          // what the user consented to
	Requested     []string          // scope parameter; empty means "everything allowed"
}

// Decision is what the delegated token will carry.
type Decision struct {
	Scopes []string
	Act    *tokencheck.Actor
}

// Allowed is the most this exchange could grant.
func Allowed(in Input) []string {
	return scope.Intersect(scope.Intersect(in.SubjectScopes, in.AgentScopes), in.Consent)
}

// Decide applies the delegation rules.
func Decide(in Input) (Decision, error) {
	if slices.Contains(in.SubjectAct.Chain(), in.AgentID) {
		return Decision{}, ErrActorInChain
	}
	act := &tokencheck.Actor{Sub: in.AgentID, Act: in.SubjectAct}
	if act.Depth() > tokencheck.MaxChainDepth {
		return Decision{}, fmt.Errorf("%w: would be %d, limit %d", ErrChainTooDeep, act.Depth(), tokencheck.MaxChainDepth)
	}

	allowed := Allowed(in)
	granted := allowed
	if len(in.Requested) > 0 {
		var excess []string
		for _, s := range in.Requested {
			if !slices.Contains(allowed, s) {
				excess = append(excess, s)
			}
		}
		if len(excess) > 0 {
			return Decision{}, fmt.Errorf("%w: %s", ErrEscalation, scope.Join(excess))
		}
		granted = in.Requested
	}
	if len(granted) == 0 {
		return Decision{}, ErrNoScopes
	}
	return Decision{Scopes: granted, Act: act}, nil
}
