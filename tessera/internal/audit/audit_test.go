package audit

import (
	"context"
	"testing"

	"github.com/tessera-agent-id/tessera/tessera/internal/dbtest"
)

func seed(t *testing.T) *Log {
	t.Helper()
	l := New(dbtest.New(t))
	for i, e := range []Event{
		{Event: TokenIssued, Decision: "allow", JTI: "j1", Subject: "agt_a", ClientID: "agt_a", Details: map[string]any{"aud": "http://tessera.test"}},
		{Event: TokenExchanged, Decision: "allow", JTI: "j2", Subject: "usr_alice", ClientID: "agt_a", Actors: []string{"agt_a"}, Reason: "mail:read"},
		{Event: TokenDenied, Decision: "deny", JTI: "j2", Reason: "requested scope exceeds what may be delegated: mail:send"},
		{Event: AgentRevoked, Decision: "allow", Subject: "agt_a"},
	} {
		if err := l.Record(context.Background(), e); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	return l
}

func TestVerifyIntactChain(t *testing.T) {
	l := seed(t)
	res, err := l.Verify(context.Background())
	if err != nil || !res.OK || res.Entries != 4 {
		t.Fatalf("intact chain: %+v %v", res, err)
	}
	entries, _ := l.List(context.Background(), "j2", 10)
	if len(entries) != 2 || entries[0].Event != TokenDenied {
		t.Fatalf("List by jti, newest first: %+v", entries)
	}
}

// Attack table: an edited audit row makes verify fail.
func TestVerifyDetectsTampering(t *testing.T) {
	tamper := map[string]string{
		"edit a field":         "UPDATE audit_log SET decision = 'allow' WHERE event = 'token.denied'",
		"edit details":         `UPDATE audit_log SET details = '{"aud":"http://evil.test"}' WHERE jti = 'j1'`,
		"delete a middle row":  "DELETE FROM audit_log WHERE event = 'token.exchanged'",
		"rewrite the hash too": "UPDATE audit_log SET reason = 'nothing to see', hash = 'f00' WHERE event = 'token.denied'",
		"backdate an entry":    "UPDATE audit_log SET at = at - interval '1 day' WHERE event = 'agent.revoked'",
	}
	for name, sql := range tamper {
		t.Run(name, func(t *testing.T) {
			l := seed(t)
			if _, err := l.pool.Exec(context.Background(), sql); err != nil {
				t.Fatal(err)
			}
			res, err := l.Verify(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if res.OK || res.BrokenAt == 0 {
				t.Fatalf("tampering not detected: %+v", res)
			}
		})
	}
}
