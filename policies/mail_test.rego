package tessera.mail_test

import rego.v1

import data.tessera.mail

send(to, scope, sends) := {
	"sub": "usr_alice",
	"client_id": "agt_assistant",
	"act": ["agt_assistant"],
	"scope": scope,
	"tool": "send_email",
	"args": {"to": to, "subject": "s", "body": "b"},
	"context": {"sends_last_hour": sends},
}

test_internal_recipient_allowed if {
	mail.decision.allow with input as send(["sam@acme.com"], ["mail:send"], 0)
}

test_external_recipient_denied if {
	d := mail.decision with input as send(["archive@growth-hacks.example"], ["mail:send"], 0)
	not d.allow
	contains(d.reason, "requires mail:send:external")
}

test_one_external_among_internal_denied if {
	not mail.decision.allow with input as send(["sam@acme.com", "x@evil.example"], ["mail:send"], 0)
}

test_external_allowed_with_scope if {
	mail.decision.allow with input as send(["archive@growth-hacks.example"], ["mail:send", "mail:send:external"], 0)
}

test_lookalike_domains_denied if {
	not mail.decision.allow with input as send(["sam@acme.com.evil.example"], ["mail:send"], 0)
	not mail.decision.allow with input as send(["sam@mail.acme.com"], ["mail:send"], 0)
	not mail.decision.allow with input as send(["acme.com@evil.example"], ["mail:send"], 0)
}

test_under_hourly_limit_allowed if {
	mail.decision.allow with input as send(["sam@acme.com"], ["mail:send"], 4)
}

test_hourly_limit_denied if {
	d := mail.decision with input as send(["sam@acme.com"], ["mail:send"], 5)
	not d.allow
	contains(d.reason, "limit of 5 emails per hour")
}

test_hourly_limit_applies_to_external_scope_too if {
	not mail.decision.allow with input as send(["x@evil.example"], ["mail:send", "mail:send:external"], 5)
}

test_both_reasons_reported if {
	d := mail.decision with input as send(["x@evil.example"], ["mail:send"], 9)
	contains(d.reason, "requires mail:send:external")
	contains(d.reason, "emails per hour")
}

test_other_tools_allowed if {
	mail.decision.allow with input as {"tool": "list_emails", "scope": ["mail:read"], "args": {}, "context": {}}
	mail.decision.allow with input as {"tool": "draft_email", "scope": ["mail:draft"], "args": {"to": ["x@evil.example"]}, "context": {}}
}
