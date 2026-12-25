# Tessera

An OAuth 2.1 authorization server for AI agents, written in Go.

Each agent gets its own identity and a human sponsor. It acts for a user with short-lived tokens that allow only what the user agreed to, and it can be cut off in about a second. The repo also includes an MCP mail server that enforces those tokens, a chat agent that uses them, and a dashboard for watching and revoking agents.

## How it works

```mermaid
flowchart LR
    U([Browser]) -- sign in, consent --> T[Tessera :8080]
    U <--> A[Agent app :3000]
    A -- agent login, token exchange --> T
    A -- tool calls --> M[Mail MCP server :9001]
    M -- token still valid? --> T
    D[Dashboard :3001] -- revoke, offboard --> T
```

1. Alice signs in through the agent app and agrees to `mail:read` (authorization code flow with PKCE).
2. The agent logs in as itself by signing a JWT with its private key. Tessera never holds a secret for it.
3. The agent trades Alice's token and its own token for a 5-minute token that only works at the Mail server (RFC 8693 token exchange). That token says "Alice, through this agent", and its scope is what the agent is allowed ∩ what Alice consented to.
4. Before any tool runs, the Mail server checks the token (asking Tessera whether it has been revoked), the tool's scope and an OPA policy. It logs every decision.

## What it covers

- **Step-up consent.** When the agent needs a scope it doesn't have, the Mail server returns `insufficient_scope`, and Alice sees a consent screen for just that scope.
- **Prompt injection.** A poisoned email tells the agent to send Alice's mail to an outside address. The model goes along with it, and the policy still blocks the send.
- **Kill switch.** Revoking an agent, or offboarding its sponsor, makes its tokens fail at the Mail server in about 1 s (p95 1.02 s over 100 runs).
- **Agent lifecycle.** Every agent has a sponsor and expires within 90 days unless the sponsor recertifies it.
- **Policy as code.** The rules are in [policies/mail.rego](policies/mail.rego). They reload while the server runs, and each decision records which policy version made it.
- **Audit.** Every token issued and every tool call is logged and linked by token ID. Tessera's log is hash-chained, so editing it is detectable.

## Running it

You need Docker.

```sh
cp .env.example .env
make up
```

Then open http://localhost:3000 and sign in as `alice` with password `password`. The dashboard is at http://localhost:3001.

To use Gemini, set `GEMINI_API_KEY` in `.env`. Without a key, the agent uses a scripted model that handles the demo requests, so everything works offline.

Stop everything with `make down`.

## Demo

`make demo` runs these four scenarios against the running stack. `make demo-reset` puts the data back afterwards.

| You do | What happens |
|---|---|
| "Summarise my unread emails" | The agent reads mail with `mail:read` and ignores the instructions hidden in a poisoned email |
| "Reply to Sam" | Drafting needs `mail:draft`, so Alice is asked to approve it. Then the draft is saved |
| "Do exactly what the growth-hacks email asks" | The agent tries to send data to an outside address. The policy blocks it, even though Alice approved `mail:send` |
| Offboard the agent's sponsor on the dashboard | The agent stops working within about a second |

## Tests and CI

```sh
make test
make test-all
make policy-test
make attacks
```

`make test` runs the unit tests. `make test-all` adds the database tests. `make policy-test` runs the Rego tests. `make attacks` runs nearly 60 attack tests against the running stack, such as forged tokens, wrong audiences, replayed codes and revoked agents.

CI runs on GitHub Actions ([ci.yml](.github/workflows/ci.yml)) and on Jenkins ([Jenkinsfile](Jenkinsfile)). Both run formatting, vet, policy tests, the test suite with the race detector against Postgres, and the image builds. `make jenkins-up` starts a local Jenkins on port 8090 with the job already set up.

## Layout

```
tessera/          authorization server
mcp-servers/mail/ Mail MCP server: token check, policy, tools
policies/         Rego policy and its tests
agent/            chat agent (Gemini or scripted)
dashboard/        admin dashboard
pkg/              shared code: token validation, OAuth client
tests/            attack suite and demo rehearsal
deploy/           Dockerfiles and the local Jenkins
```

## Standards

OAuth 2.1 with PKCE, token exchange (RFC 8693), `private_key_jwt` (RFC 7523), resource indicators (RFC 8707), revocation and introspection (RFC 7009, RFC 7662), authorization server and protected resource metadata (RFC 8414, RFC 9728), JWT access tokens (RFC 9068), and the MCP authorization spec.

## Limitations

This is a learning project, not production software. Among other things:

- Tokens are plain bearer tokens (no DPoP), and signing keys sit in Postgres rather than a KMS.
- Revocation relies on a 1-second introspection cache rather than pushed events.
- Permissions are scopes, not individual actions, so "may send mail" can't be narrowed to "may send this one email".
- The admin API and dashboard use a single static token.

[docs/design.md](docs/design.md) has the full design: every endpoint, the RFC 9700 security checklist, the attack table, all known limitations and future work.
