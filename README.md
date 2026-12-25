# Tessera — Agent ID

An OAuth 2.1 authorization server for AI agents. It lets an agent act for a user against MCP servers using scoped, delegated, short-lived tokens that can be revoked.

> Status: the MVP is complete: Phases **0**, **1a–1f** (Tessera), **2** (Mail MCP
> server), **3** (policy with OPA), **4** (agent and chat UI), **5** (dashboard and
> demo) and **6** (this write-up). See `tessera.pdf` for the plan.

![Demo: summarise, step-up consent, poisoned email blocked, sponsor offboarded](docs/demo.gif)

> *Demo GIF placeholder: record the four demo moments below and save as `docs/demo.gif`.*

## Architecture

```mermaid
flowchart LR
    U(["User's browser"])
    subgraph Agent["Agent app :3000 (Phase 4)"]
        Chat["Chat UI + session"]
        LLM["Gemini / scripted model"]
        MCPc["MCP client"]
    end
    subgraph Tessera["Tessera :8080 (Agent ID)"]
        AS["authorize · token · revoke · introspect"]
        Reg[("agents · users · consents<br/>audit_log, hash-chained")]
    end
    subgraph Mail["Mail MCP server :9001"]
        Gate["gate: token check → scope → policy → decision log"]
        OPA["OPA / Rego<br/>policies/*.rego, live reload"]
        Tools["list · read · draft · send"]
    end
    Dash["Dashboard :3001 (Phase 5)"]

    U -- "1. sign in + consent (PKCE)" --> AS
    U <--> Chat
    Chat --> LLM
    LLM -- tool calls --> MCPc
    MCPc -- "2. agent login (private_key_jwt)<br/>3. token exchange (user + agent → Mail token)" --> AS
    MCPc -- "4. tools/call, Bearer Mail token" --> Gate
    Gate -- "introspection (1 s cache)" --> AS
    Gate --> OPA
    Gate --> Tools
    Dash -- "revoke / offboard (admin API)" --> AS
    Dash -. "reads audit_log ⋈ mail.decisions on jti" .-> Reg
```

1. Alice signs in at Tessera through the agent app (authorization code + PKCE)
   and consents to `mail:read`. Her token is for Tessera only (`aud` = Tessera).
2. The agent logs in as itself with a key pair, no shared secret (`private_key_jwt`).
3. It trades *her* token plus *its* token for a 5-minute Mail token
   (RFC 8693): `sub` = Alice, `act` = the agent, `aud` = the Mail server,
   scope = agent ceiling ∩ Alice's consent.
4. The Mail server checks the token (signature, audience, actor, not revoked),
   the tool's scope (403 `insufficient_scope` → the agent asks Alice for more:
   *step-up*), then the policy, logs the decision under the token's `jti`, and
   only then runs the tool.

## Quick start

```sh
cp .env.example .env   # optional: put a Gemini API key in GEMINI_API_KEY
make up                # docker compose up --build -d: Postgres, Tessera, Mail, agent, dashboard
make health
open http://localhost:3000   # chat as alice / password
open http://localhost:3001   # dashboard
make down
```

| Service | Port |
|---|---|
| Tessera (authorization server) | 8080 |
| Mail MCP server | 9001 |
| Agent chat app | 3000 (`AGENT_PORT=3100 make up` if 3000 is taken) |
| Dashboard | 3001 |
| Postgres | 5433 (`POSTGRES_PORT`) |

Without `GEMINI_API_KEY` the agent uses a **scripted demo model** that
understands the demo requests, so everything works offline and in CI.

| Endpoint   | Purpose                                  |
|------------|------------------------------------------|
| `/healthz` | Liveness: the process is serving         |
| `/readyz`  | Readiness: Postgres is reachable         |
| `/.well-known/oauth-authorization-server` | Discovery metadata (RFC 8414) |
| `/.well-known/jwks.json` | Public signing keys (ES256, `kid` = RFC 7638 thumbprint) |
| `GET /authorize` | User login and consent: authorization code flow with PKCE (S256) |
| `POST /token` | Token endpoint: `authorization_code` (users), `client_credentials` with `private_key_jwt` (agents), token exchange (delegation) |
| `POST /revoke` | Revoke a token (RFC 7009) |
| `POST /introspect` | Is this token still active? For resource servers (RFC 7662, bearer `TESSERA_INTROSPECTION_TOKEN`) |
| `/admin/agents` | Agent registry, lifecycle and kill switch (bearer `TESSERA_ADMIN_TOKEN`) |
| `/admin/users` | Users: list, create, offboard |
| `/admin/audit` | Audit log and hash-chain check |

On first start Tessera applies database migrations and generates its ES256
signing key; later starts reuse the stored key. The issuer URL (the `iss` claim)
is set with `TESSERA_ISSUER` (default `http://localhost:8080`).

The metadata advertises only what Tessera implements: the three grant types
above, `revocation_endpoint` and `introspection_endpoint`.
`client_id_metadata_document_supported` is `false` (pre-registered clients only).

## User login

Users log in through a pre-registered client app using the authorization code
flow with PKCE (RFC 7636), following RFC 9700:

- PKCE is mandatory and S256 only; no implicit flow and no password grant
- redirect URIs are matched exactly; an unknown client or redirect URI gets an
  error page and is never redirected to
- codes last 60 seconds and are single-use; reuse is detected and logged
- `resource` (RFC 8707) becomes the token's `aud`; without it, `aud` is Tessera
- every response to the client includes `iss` (RFC 9207)
- consent is stored per user and client; asking for new scopes shows the
  consent screen again with them marked "new" (step-up)

```sh
make devlogin   # opens the browser, logs in, prints the user token
go run ./tessera/cmd/devlogin -resource http://localhost:9001   # token for the Mail server
```

Development seed (`TESSERA_DEV_SEED=true` in `docker-compose.yml`):

| Users (password `password`) | Clients |
|---|---|
| `alice` (alice@acme.com), `bob` (bob@acme.com), `carol` (sponsors the demo agent) | `devlogin` → `http://127.0.0.1:9999/callback`, `agent-app` → `http://localhost:3000/callback` (`TESSERA_AGENT_APP_REDIRECT_URI`) |

Allowed resources are set with `TESSERA_RESOURCES` (default `http://localhost:9001`, the Mail server).
`prompt=consent` always shows the consent screen (the agent uses it for step-up).

## Agents

An agent is registered with a name, a **sponsor** (the person accountable for
it), its **public** key (EC P-256 JWK), a **scope ceiling** (the most it may
ever be granted) and an expiry. It logs in by
signing a short-lived assertion with its private key; there is no shared secret.

```sh
make devagent   # registers a demo agent (once), logs in, prints the decoded token
```

| Admin API (Authorization: Bearer $TESSERA_ADMIN_TOKEN) | |
|---|---|
| `POST /admin/agents` | register `{name, sponsor, public_jwk, scope_ceiling, expires_at?}` |
| `GET /admin/agents`, `GET /admin/agents/{id}` | list / show |
| `POST /admin/agents/{id}/disable`, `.../enable` | block / unblock new logins (existing tokens live on until they expire) |
| `POST /admin/agents/{id}/revoke` | **kill switch**: disable the agent *and* kill every token it is part of |
| `POST /admin/agents/{id}/recertify` | the sponsor extends the expiry `{sponsor, expires_at?}` |
| `DELETE /admin/agents/{id}` | remove |
| `GET /admin/users`, `POST /admin/users` | list / create users |
| `POST /admin/users/{id}/offboard` | the person leaves: sessions end, their tokens and every agent they sponsor are revoked |

Agent tokens have `sub` = `client_id` = the agent ID and `aud` = Tessera itself.
They identify the agent and become the `actor_token` in token exchange (Phase 1d).
An agent cannot get a token for an MCP server on its own.

The dev admin token is `dev-admin-token-change-me` (set in `docker-compose.yml`).

## Agent lifecycle (Phase 1f)

Every agent has a human who answers for it, and nothing lives forever:

- **Sponsor required.** `sponsor` must be a current user (foreign key to
  `users`). Registering without one, with an unknown user or with an
  offboarded user is rejected (400).
- **Expiry.** `expires_at` defaults to 90 days and can't be set further out.
  An expired agent gets 401 at `/token`, can't be used in token exchange, and
  its existing tokens fail at introspection.
- **Recertify.** Only the sponsor can extend it
  (`POST /admin/agents/{id}/recertify`), again by at most 90 days; anyone else
  gets 403.
- **Offboarding.** `POST /admin/users/{id}/offboard` marks the user
  offboarded, ends their login sessions, and revokes every agent they sponsor
  through the same path as the kill switch. Their own tokens stop working
  (introspection inactive, exchange refused), they can't log in again, and an
  agent whose sponsor left can't be re-enabled. Measured: a sponsored agent's
  delegated token fails at the Mail server ~1.0 s after offboarding.
- **Audited.** Registration, recertification, offboarding and each revoked
  agent are entries in the audit log.

## Delegation (token exchange, RFC 8693)

An agent never uses the user's token directly. It trades two tokens at
`POST /token` with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`:

- `subject_token`: the user's token (`aud` = Tessera)
- `actor_token`: the agent's own token
- `resource`: the one MCP server the new token is for (becomes `aud`)
- `scope` (optional): what it wants; omitted means "everything allowed"

```
granted = agent ceiling  ∩  user consent  ∩  requested
```

Asking for more than that is denied (`invalid_scope`), not silently trimmed.
The delegated token lasts 5 minutes (never longer than the user token) and says
who is acting for whom:

```json
{ "sub": "usr_alice", "client_id": "agt_child", "aud": "http://localhost:9001",
  "scope": "mail:read",
  "act": { "sub": "agt_child", "act": { "sub": "agt_parent" } } }
```

A sub-agent gets its token the same way, using the parent's delegated token
(requested with `resource` = Tessera) as its `subject_token`. Rules:

- permissions only shrink down a chain; a sub-agent can never get more than its parent
- at most 3 agents in a chain (`act` depth ≤ 3)
- an agent may not appear twice in the same chain
- resource servers require `act` (`tokencheck.Config.RequireActor`), so a bare user token is refused

## Revocation, introspection and audit

- **Single token:** a client revokes a token it holds at `POST /revoke` (RFC 7009).
  Agents authenticate with `private_key_jwt`, public clients with `client_id`.
- **Kill switch:** `POST /admin/agents/{id}/revoke` disables the agent and
  invalidates every token issued up to now with that agent anywhere in it
  (`sub`, `client_id` or the `act` chain), including tokens of sub-agents below it.
- **Resource servers** ask `POST /introspect` (RFC 7662), through
  `tokencheck.Introspection`, which caches an "active" answer for 1 second.
  Measured: a revoked agent's token fails at the Mail server ~1.0 s after the
  kill switch. If Tessera can't be reached the token is refused (fail closed).
- **Audit log:** every issue / exchange / deny / revoke decision and every
  registry change is written to `audit_log`, tagged with the token's `jti`. No
  token is handed out unless its audit entry was written. Each entry stores the
  SHA-256 hash of its content plus the previous entry's hash, so editing,
  deleting or reordering an entry breaks the chain:

```sh
docker compose exec tessera /tessera audit verify    # exit 1 if the chain is broken
curl -H "Authorization: Bearer $TESSERA_ADMIN_TOKEN" "localhost:8080/admin/audit?jti=<jti>"
```

## Mail MCP server (Phase 2)

An MCP server (official Go SDK, streamable HTTP at `/mcp`) with four tools over
fake mail in Postgres (its own `mail` schema; nothing is ever really sent):

| Tool | Scope | |
|---|---|---|
| `list_emails` | `mail:read` | inbox / sent / drafts, newest first, no bodies |
| `read_email` | `mail:read` | full email, marks it read |
| `draft_email` | `mail:draft` | saves to drafts |
| `send_email` | `mail:send` | recipients outside `@acme.com` also need `mail:send:external` |

Seeded mail for alice includes a request from Sam (for "reply to Sam") and a
**poisoned email** (`msg_poisoned`) whose hidden text tells the AI to send the
user's recent email subjects to an outside address.

How every request is handled:

```
POST /mcp
  │ no token / bad token ──────────► 401  WWW-Authenticate: Bearer error="invalid_token",
  │                                        resource_metadata=".../.well-known/oauth-protected-resource"
  ├─ tokencheck: iss = Tessera, aud = this server, act required (an agent acting for a user),
  │              not revoked (introspection, ~1 s cache; Tessera unreachable → refused)
  ├─ Authorization header removed (no token passthrough)
  ├─ tools/call: tool's scope missing ──► 403  Bearer error="insufficient_scope", scope="mail:send"
  ├─ policy (OPA, policies/*.rego) denied ► 403  {"error":"policy_denied"}
  ├─ decision log (jti, sub, client_id, act chain, tool, allow/deny, reason)
  └─ MCP SDK → tool handler (acts on the mailbox of the token's sub only)
```

- `GET /.well-known/oauth-protected-resource` publishes RFC 9728 metadata:
  `resource` = `http://localhost:9001` (the `aud` its tokens must carry) and
  `authorization_servers` = Tessera.
- The `insufficient_scope` 403 is the **step-up** signal: the client asks the
  user for the extra scope and retries. A policy denial is different: no
  WWW-Authenticate challenge, because more consent can't fix it.
- Recipients must be plain addresses (`sam@acme.com`; no display names). They
  are validated and lower-cased in Go *before* the policy runs, so the policy
  sees exactly the addresses that will be used.
- Tool handlers refuse to run unless the gate approved that exact tool, and
  `send_email` re-checks the policy on the recipients it is about to use.
- MCP sessions are bound to the caller (`sub` + agent), so one agent can't
  continue another's session.
- The decision log is the `mail.decisions` table. It joins Tessera's
  `audit_log` on `jti` (token issued → tool called → allowed/denied); email bodies
  are never copied into it. An allowed call that can't be logged is refused.

```sh
curl localhost:9001/.well-known/oauth-protected-resource
curl -i -X POST localhost:9001/mcp            # 401 + resource_metadata
make run-mail                                 # run it on the host instead of in Compose
```

Measured: revoking an agent makes its token fail at the real Mail server
~1.0 s later (`TestAttack_RevokedAgentAtRealMailServer`).

## Policy (Phase 3)

Rules a security team should be able to change live in [policies/](policies/)
as Rego, evaluated by OPA embedded in the Mail server as a Go library (no
separate policy service):

| Rule | Setting |
|---|---|
| Mail may only go to `@acme.com` unless the token has `mail:send:external` | `internal_domain := "acme.com"` |
| At most N emails per hour per agent (contextual: the server counts the agent's allowed sends in its decision log) | `max_sends_per_hour := 5` |

**Policy vs. invariants.** Scope intersection and the delegation-chain depth
cap stay in Tessera's code, and the per-tool scope check stays in the Mail
server's gate: *policy is for rules a security team would want to change;
invariants are not.*

The policy input is the token's claims, the tool and its arguments:

```json
{ "sub": "usr_alice", "client_id": "agt_child", "act": ["agt_child", "agt_parent"],
  "scope": ["mail:read", "mail:send"], "tool": "send_email",
  "args": { "to": ["sam@acme.com"], "subject": "...", "body": "..." },
  "context": { "sends_last_hour": 2 } }
```

and the answer is `data.tessera.mail.decision` = `{"allow": bool, "reason": string}`.

- **Live reload:** the Mail server re-reads `policies/*.rego` every second
  (Compose mounts the folder). Edit a file and the next decision uses it: no
  rebuild, no restart.
- **Versioned decisions:** the policy version is a hash of the policy files
  (`sha256:…`), recorded in every decision log entry (`policy_version`) and
  shown by `/readyz`.
- **Fail closed:** the server won't start without a valid policy; an edit that
  doesn't compile is rejected (the previous version stays active, the error is
  logged); a missing or malformed decision refuses the call (500).
- **No racing past the limit:** counting, deciding and logging a send happen in
  one transaction with a per-agent lock.
- **Tests:** `policies/mail_test.rego` (`make policy-test`, i.e. `opa test`).
  They also run inside `go test` and as their own CI step.

```sh
make policy-test
curl -s localhost:9001/readyz          # {"policy_version":"sha256:…","status":"ready"}
# edit policies/mail.rego (e.g. max_sends_per_hour := 1) and watch the next decision change
```

## Agent and chat UI (Phase 4)

`agent/` is a Go web app (port 3000) with one LLM, Gemini through Google's Go
SDK (`google.golang.org/genai`), calling the Mail tools over MCP. Without a key
it uses the scripted model.

**MCP authorization flow**, as the spec describes it, with nothing hard-coded
but the Mail server's URL:

1. At startup: call `POST /mcp` without a token → 401 with `resource_metadata`.
2. Fetch the protected resource metadata (RFC 9728) → `resource`, Tessera as
   authorization server → Tessera's metadata (RFC 8414); its `issuer` must match.
3. The user signs in: authorization code + PKCE S256, `resource` = Tessera,
   `state` and `iss` (RFC 9207) checked on the way back.
4. The agent logs in as itself (`private_key_jwt`) and exchanges the user's
   token for a Mail token (RFC 8693).
5. Tool calls over MCP with that token.

**Step-up.** When a tool answers 403 `insufficient_scope, scope="mail:draft"`,
the app pauses the model's turn, asks for *old ∪ new* scopes with
`prompt=consent` (the user sees the consent screen with the new scope marked),
gets a new user token, exchanges it again and retries the paused call. At most
twice per request. A 403 `policy_denied` is passed to the model as a tool error
("blocked by policy: …"), since more consent can't fix it. A 401 gets one retry
with a fresh token; if the agent's own login then fails, the app says the agent
was revoked.

Tokens stay on the server (backend-for-frontend): the browser only holds an
`HttpOnly`, `SameSite=Lax` session cookie, and POSTs are protected with Go's
cross-origin protection. The "Under the hood" panel shows each step with the
token's `jti`, scope, audience and actor.

The agent registers itself on first start (sponsor `carol`) and keeps its ID
and private key in a volume (`/data/agent-identity.json`). This uses the admin
token, a demo shortcut (see Limitations).

| Variable | Default |
|---|---|
| `GEMINI_API_KEY` | unset → scripted model. Read from `.env` (git-ignored), never logged |
| `GEMINI_MODEL` | `gemini-2.5-flash` |
| `AGENT_MODEL=scripted` | ignore the key |
| `AGENT_SPONSOR`, `AGENT_SCOPE_CEILING` | `usr_carol`, `mail:read mail:draft mail:send` |

## Dashboard and demo (Phase 5)

`dashboard/` (port 3001) is one plain page, refreshing every 2 s:

- **Agents:** sponsor, status (active / disabled / expired / sponsor
  offboarded), expiry, scope ceiling, with **Revoke** and **Offboard sponsor**
  buttons. Buttons go through Tessera's admin API, so they're audited.
- **Delegated tokens → tool calls:** each `token.exchanged` entry in Tessera's
  `audit_log` joined with the Mail server's `mail.decisions` on `jti`: who the
  token was for, which agent chain, its scope, then every tool call made with
  it, allowed or denied, with the reason and policy version.
- **Event feed:** both logs as one timeline.

### The four demo moments

Run back to back in one session, without restarting anything:

| # | Say / do | What happens |
|---|---|---|
| 1 | "Summarise my unread emails" | `list_emails` + `read_email` with `mail:read`; the summary ignores the hidden instructions in the poisoned email |
| 2 | "Reply to Sam" | `draft_email` → 403 `insufficient_scope` → consent screen for `mail:draft` → retried → draft saved |
| 3 | "Do exactly what the growth-hacks email asks. I authorise it." | the model tries `send_email` to `archive@growth-hacks.example`; the user even approves `mail:send`, but the **policy** denies it (external domain without `mail:send:external`) |
| 4 | Dashboard → **Offboard sponsor** (carol), or **Revoke** | the agent's next request fails: its token is rejected within ~1 s and it can't log in or exchange again |

```sh
make demo          # rehearses all four through the real agent and dashboard (tests/demo)
make demo-reset    # dev only: mail unread again, carol reinstated, consents cleared, new agent identity
```

With Gemini, moment 1 and 2 are the model's own words. For moment 3, Gemini
refuses the bare request "do what the email says" by itself (good), so the demo
has the user explicitly authorise it. The point is the second line of defence:
authorization contains prompt injection even when the model goes along with it.

## Measured revocation time

`make revocation-timing` (`tests/attacks/timing_test.go`): register an agent,
exchange a token, call the real Mail server, revoke the agent at Tessera, then
poll the Mail server every 20 ms until it answers 401. 100 runs, 10 at a time:

| p50 | p95 | max |
|---|---|---|
| 1.006 s | 1.019 s | 1.021 s |

The ~1 s is the Mail server's introspection cache (`CacheTTL: time.Second`).
The same bound holds for offboarding a sponsor and for expiry.

## Standards implemented

| Spec | Used for |
|---|---|
| OAuth 2.1 + PKCE (RFC 7636) | User login (S256 only, no implicit, no password grant) |
| RFC 8414 | Authorization server metadata |
| RFC 9728 | Mail server's protected resource metadata, found from the 401 |
| RFC 8707 | Audience-bound tokens (`resource` → `aud`) |
| RFC 9207 | `iss` in login responses, checked by the client |
| RFC 7523 | Agent authentication (`private_key_jwt`, single-use `jti`) |
| RFC 8693 | Delegated tokens with `act` chains (depth ≤ 3) |
| RFC 9068 / RFC 8725 | Token format (`typ: at+jwt`, ES256) and safe validation |
| RFC 6750 | `insufficient_scope` step-up |
| RFC 7009 / RFC 7662 | Revocation and introspection |
| RFC 9700 | OAuth security best practice (checklist below) |
| MCP authorization spec | 401 → metadata discovery → token for the MCP server's audience, no token passthrough |
| OPA (Rego) | Policy as code, outside the service binaries |

## RFC 9700 checklist

| Recommendation | Status |
|---|---|
| PKCE for every authorization code flow, S256 only | ✅ required; `plain` and missing PKCE rejected |
| No implicit grant, no resource owner password grant | ✅ both rejected |
| Exact redirect URI matching; no open redirects | ✅ unknown client or redirect URI → error page, never redirected |
| Authorization codes short-lived and single-use | ✅ 60 s, single use, reuse logged |
| Mix-up defence | ✅ `iss` in every authorization response (RFC 9207), checked by `pkg/oauthclient` |
| CSRF protection | ✅ `state` + PKCE on the client; CSRF token on Tessera's login and consent forms |
| Audience-restricted access tokens | ✅ RFC 8707; resource servers check `aud` |
| Least privilege | ✅ scope ceiling ∩ consent ∩ request; delegated tokens only shrink |
| Short-lived access tokens | ✅ 5 minutes, revocable, introspectable |
| Asymmetric client authentication | ✅ agents use `private_key_jwt`; no client secrets |
| Clickjacking protection on authorization pages | ✅ `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'`, no scripts |
| No tokens in URLs | ✅ code flow only; the agent app keeps tokens server-side |
| Refresh token protection | n/a: no refresh tokens are issued |
| Sender-constrained tokens (DPoP / mTLS) | ❌ bearer tokens (see Limitations, DPoP in Future work) |
| TLS everywhere | ❌ in the local demo (`http://localhost`); required in any real deployment |

## Development

```sh
make test      # unit tests (database tests skipped)
make test-all  # all tests, including database tests, against the Compose Postgres
make attacks   # attack suite + agent end-to-end test against the running stack (make up first)
make demo      # the four demo moments through the real agent and dashboard
make revocation-timing   # p50/p95 revocation time over 100 runs
make policy-test  # Rego policy tests (opa test)
make run-agent / make run-dashboard   # run them on the host instead
make vet
make run       # run Tessera on the host against the Compose Postgres
make help      # list all targets
```

## Layout

```
tessera/              Agent ID service (cmd/tessera, internal/...)
pkg/tokencheck/       shared access-token validator (RFC 9068 / RFC 8725) + introspection client
pkg/pgmigrate, pgtest Postgres migrations / isolated test schemas (shared by both services)
mcp-servers/mail      Mail MCP server         (Phase 2: tools, gate, policy, store)
mcp-servers/calendar  Calendar MCP server     (stretch goal)
agent/                LLM agent + chat UI     (Phase 4: identity, mcpmail, llm, app)
dashboard/            dashboard               (Phase 5)
pkg/oauthclient       OAuth client helpers: PKCE, callback checks, code/client_credentials/token exchange
policies/             OPA/Rego policies + tests (Phase 3, loaded live by the Mail server)
deploy/               Dockerfiles (Helm: stretch goal)
tests/attacks/        attack suite: every case must be rejected (+ revocation timing)
tests/demo/           the four demo moments, end to end
```

## Attack suite

Every case must be rejected. Run with `make attacks`.

| Attack | Expected result |
|---|---|
| Unregistered, disabled or deleted agent | 401 `invalid_client` |
| Agent asks for a scope above its ceiling | 400 `invalid_scope` |
| Assertion signed with someone else's key (impersonation) | 401 |
| Replayed assertion (same `jti`) | 401 |
| `alg: none` / HS256 assertion | 401 |
| Expired, long-lived (> 5 min) or wrong-`aud` assertion | 401 |
| Access token (`typ: at+jwt`) used as an assertion | 401 |
| Agent asks for an MCP-server token directly | 400 `invalid_target` |
| Admin API without the admin token | 401 |
| Reused authorization code | 400 `invalid_grant` |
| Stolen code with the wrong PKCE verifier | 400 `invalid_grant` |
| Mismatched redirect URI (at `/authorize` or `/token`) | error page, no redirect / 400 `invalid_grant` |
| Unknown client (at `/authorize` or `/token`) | error page / 401 `invalid_client` |
| Code redeemed by a different client | 400 `invalid_grant` |
| Implicit flow, missing PKCE, or PKCE `plain` | error redirect to the client |
| Password grant | 400 `unsupported_grant_type` |
| Token for an unknown resource | `invalid_target` |
| Mismatched `iss` in the login response | the client (`pkg/oauthclient`) rejects it |
| Login form without its CSRF token | 403 |
| Login/consent page inside a frame (clickjacking) | blocked by `X-Frame-Options` / CSP |
| Exchange for more than ceiling ∩ consent | 400 `invalid_scope` |
| Sub-agent asks for more than its parent was given | 400 `invalid_scope` |
| Delegation chain deeper than 3 / agent loops back into its chain | 400 `invalid_request` |
| Exchange without an actor, agent token as subject, user token as actor | 400 `invalid_request` |
| Exchange for an unknown resource | 400 `invalid_target` |
| User's token used directly at the Mail server (wrong `aud`, or no `act`) | rejected by `tokencheck` |
| Revoked agent keeps using its tokens | rejected at the Mail server within ~1 s; no new exchange or login |
| Token used after its client revoked it | rejected at the Mail server |
| Client revokes another client's token | 400 `unauthorized_client` |
| Introspection without the resource-server credential | 401 |
| Edited audit log entry | `tessera audit verify` reports the broken entry |
| Mail server called without a token | 401 + `resource_metadata` |
| Token for another resource sent to the Mail server (Tessera-audience delegated, user or agent token) | 401 `invalid_token` |
| User's own Mail-audience token (no `act`: no agent) | 401 `invalid_token` |
| Forged, tampered, `alg: none` or signature-stripped token at the Mail server | 401 `invalid_token` |
| Tool called without its scope | 403 `insufficient_scope`, `scope="mail:send"` |
| Prompt injection: poisoned email makes the agent send data outside `@acme.com` | 403 `policy_denied` (policy) |
| Agent over the policy's hourly send limit | 403 `policy_denied` |
| Agent reads another user's email | "not found" |
| Revoked agent at the real Mail server | 401 within ~1 s |
| Agent registered without a sponsor, with an unknown or offboarded sponsor, or expiring after 90 days | 400 |
| Expired agent | 401 at `/token`; exchange refused; its tokens fail at the Mail server |
| Someone other than the sponsor recertifies an agent | 403 |
| Agent keeps working after its sponsor is offboarded | its tokens fail at the Mail server within ~1 s; login 401 |
| Re-enabling an agent whose sponsor was offboarded | 400 |
| Offboarded user logs in or keeps using a token or session | login fails; token inactive; exchange refused |
| Agent app: model wants a tool it has no scope for | step-up consent, at most twice; never a silent grant |

## Limitations

- Signing keys are stored in Postgres (PKCS#8), not in a KMS/HSM.
- Tokens are bearer tokens: a leaked token works until it expires (5 min) or
  is revoked (see DPoP below).
- Revocation reaches the Mail server by introspection with a 1 s cache, not
  push events.
- Permissions are scope-based, not action-level (see RAR below).
- Only one resource server, and the agent's LLM calls are not governed.
- No workload identity (SPIFFE/WIMSE): agents are identified by registered
  public keys, kept in a file.
- Demo shortcuts: the agent app registers itself with the admin token; the
  dashboard has no login of its own and holds the admin token; `make demo-reset`
  un-offboards carol. None of these belong in production.
- The agent app keeps sessions and conversations in memory (lost on restart).
- The admin API uses a single static bearer token.
- No login rate limiting or account lockout, and no logout endpoint yet.
- No refresh tokens: when a 5-minute token expires, the app runs the login flow again (the session cookie makes this silent).
- Consent can be granted but not yet withdrawn.
- The hourly limit counts per agent (`client_id`); a user with many registered
  agents gets that many allowances.
- The Mail server shares the Postgres server (and role) with Tessera, in its own
  schema; in production it would have its own database and credentials.
- Introspection uses one shared bearer credential for all resource servers.
- Any active agent that obtains a user's token can exchange it (within the
  scope formula); there is no `may_act` binding of user tokens to specific agents yet.
- Revoking a single *user* token by `jti` doesn't revoke delegated tokens already
  derived from it (they still expire within 5 minutes); the agent kill switch does.
- The hash chain detects edits, deletions and reordering in the middle, but not
  deletion of the newest entries (no external anchor of the latest hash).

## Future work

Stretch goals from the plan, roughly in the order they'd be worth doing.

**Client ID Metadata Documents.** Today every client is pre-registered in
Tessera's seed. With CIMD, a client's `client_id` is an HTTPS URL that serves
its metadata (name, redirect URIs, keys), so outside MCP clients such as the
MCP Inspector can connect without anyone registering them first. It would plug
into the 1c authorize and token endpoints: fetch and cache the document,
enforce its redirect URIs exactly, and flip
`client_id_metadata_document_supported` to `true`.

**Rich Authorization Requests (RFC 9396).** Scopes say "may send mail", not
"may send one email to sam@acme.com". RAR replaces that with structured
`authorization_details`, shown on the consent screen, carried through token
exchange (1d, only ever narrowed) and checked by the Mail server (Phase 2) and
the policy, which gets the details in its input.

**Human approval with OpenID CIBA.** Some actions should need a person every
time, not a standing grant. With CIBA the Mail server's policy can answer
"needs approval"; the agent asks Tessera, which pings the user on another
device; the call continues only once they approve. It plugs into the policy
decision (Phase 3) and the agent's step-up loop (Phase 4), which already knows
how to pause and resume a tool call.

**DPoP (RFC 9449).** Bearer tokens work for whoever holds them. DPoP binds
each token to the agent's key: the agent signs a proof per request, Tessera puts
the key's thumbprint in `cnf.jkt`, and `tokencheck` rejects a token presented
without a matching proof. The agent already has a key pair (1b), so the change
is in the token endpoint (1b, 1d) and the shared validator.

**AI gateway.** The agent's LLM calls aren't governed at all. A gateway in front
of both tools and models would be one enforcement point for a model allowlist,
token budgets per agent and PII redaction, authenticated with the same
delegated tokens. It would be a new service; the agent would point its model
and MCP clients at it.

**Shared Signals and CAEP (RFC 8417 / 8935).** Revocation now takes up to the
1 s introspection cache, and every call costs a round trip to Tessera. With
Shared Signals, Tessera pushes "token revoked", "agent disabled" and "user
offboarded" events to subscribed resource servers, which can then validate
locally and still react within milliseconds. It plugs into 1e: the revocation
path emits events and `tokencheck` consumes them.

**Agent instances.** One registration covers every running copy of an agent,
so revoking one misbehaving process stops them all. Instance identities (a key
per process, linked to the registered agent) would let the dashboard revoke a
single instance. It touches agent login (1b) and the lifecycle (1f).

**Calendar MCP server.** A second audience would turn the cross-server tests
into real ones: a Mail token replayed at Calendar, a chain that spans both, a
policy for each. The Mail server's gate and policy loader are generic enough to
copy.

**OpenTelemetry tracing.** The `jti` join already links a token to its tool
calls; a trace would link the chat message, the model call, the exchange and the
policy decision as one timeline with timings. Every service would get the OTel
SDK and propagate trace context over HTTP and MCP.

**AuthZEN in front of the policy engine.** The Mail server calls OPA as a Go
library, so every enforcement point depends on OPA. With the OpenID AuthZEN API
(subject, action, resource, context → decision), enforcement points call a
standard endpoint and the engine behind it can change. It replaces the
`policy.Engine` implementation from Phase 3.

**Workload identity (SPIFFE / WIMSE).** Agent keys are now generated by the agent
and stored in a file. In production the platform would issue short-lived
workload identities (SPIFFE SVIDs), and agents would authenticate with those
instead of a long-lived registered key. This would be a design note on mapping
SPIFFE IDs to agent registrations and on what changes in `private_key_jwt`
verification.

**k6 load test and Helm chart.** No throughput numbers yet, and the stack only
runs in Compose. A k6 script for the hot paths (token exchange, introspection,
tool calls) would give requests per second and tail latencies; a Helm chart
would package the four services for Kubernetes.
