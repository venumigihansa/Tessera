# Mail MCP server policy. Loaded by the Mail server (OPA embedded as a Go
# library) and reloaded automatically when this file changes: no rebuild,
# no restart. Run the tests with `make policy-test`.
#
# Input (built by the Mail server for every tools/call):
#   input.sub        the user the token is about        "usr_alice"
#   input.client_id  the agent making the call           "agt_..."
#   input.act        delegation chain, nearest first     ["agt_child", "agt_parent"]
#   input.scope      scopes in the token                 ["mail:read", "mail:send"]
#   input.tool       the MCP tool                        "send_email"
#   input.args       its arguments (send_email: "to" is validated and lower-cased)
#   input.context.sends_last_hour
#                    emails this agent was allowed to send in the last hour
#
# Scope checks and the delegation-chain cap are NOT here: they are invariants
# enforced in code (Tessera and the Mail server's gate). Policy is for rules a
# security team should be able to change.
package tessera.mail

import rego.v1

# --- settings a security team may edit --------------------------------------

internal_domain := "acme.com"

max_sends_per_hour := 5

# --- rules -----------------------------------------------------------------------

# Mail may leave the company only with explicit consent (mail:send:external).
deny contains msg if {
	input.tool == "send_email"
	not "mail:send:external" in input.scope
	some addr in input.args.to
	not is_internal(addr)
	msg := sprintf("sending to %s outside @%s requires mail:send:external", [addr, internal_domain])
}

# Contextual rule: limit how much mail one agent can send.
deny contains msg if {
	input.tool == "send_email"
	input.context.sends_last_hour >= max_sends_per_hour
	msg := sprintf("agent %s reached the limit of %d emails per hour", [input.client_id, max_sends_per_hour])
}

is_internal(addr) if {
	parts := split(addr, "@")
	count(parts) == 2
	parts[1] == internal_domain
}

# --- the answer the Mail server reads -------------------------------------------

decision := {"allow": false, "reason": concat("; ", sort(deny))} if {
	count(deny) > 0
} else := {"allow": true, "reason": "allowed by policy"}
