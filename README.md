# Tessera — Agent ID

An OAuth 2.1 authorization server for AI agents. It lets an agent act for a user against MCP servers using scoped, delegated, short-lived tokens that can be revoked.

> Status: Phases **0** (setup), **1a** (keys, token format, discovery), **1b** (agent registry, agent login), **1c** (user login and consent), **1d** (delegation via token exchange), **1e** (revocation, introspection, audit log) and **2** (Mail MCP server) are complete. **1f** (agent lifecycle) is next. See `tessera.pdf` for the full plan.

## Quick start

```sh
make up        # docker compose up --build -d (Postgres + Tessera + Mail MCP server)
make health    # curl /healthz and /readyz
make down
```

Postgres is published on host port **5433**; set `POSTGRES_PORT` to change it.
Tessera listens on **:8080**, the Mail MCP server on **:9001**.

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
| `/admin/agents` | Agent registry and kill switch (bearer `TESSERA_ADMIN_TOKEN`) |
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
| `alice` (alice@acme.com), `bob` (bob@acme.com) | `devlogin` → `http://127.0.0.1:9999/callback`, `agent-app` → `http://localhost:3000/callback` |

Allowed resources are set with `TESSERA_RESOURCES` (default `http://localhost:9001`, the future Mail server).

## Agents

An agent is registered with a name, an owner, its **public** key (EC P-256 JWK)
and a **scope ceiling**, the most it may ever be granted. It logs in by
signing a short-lived assertion with its private key; there is no shared secret.

```sh
make devagent   # registers a demo agent (once), logs in, prints the decoded token
```

| Admin API (Authorization: Bearer $TESSERA_ADMIN_TOKEN) | |
|---|---|
| `POST /admin/agents` | register `{name, owner, public_jwk, scope_ceiling}` |
| `GET /admin/agents`, `GET /admin/agents/{id}` | list / show |
| `POST /admin/agents/{id}/disable`, `.../enable` | block / unblock new logins (existing tokens live on until they expire) |
| `POST /admin/agents/{id}/revoke` | **kill switch**: disable the agent *and* kill every token it is part of |
| `DELETE /admin/agents/{id}` | remove |

Agent tokens have `sub` = `client_id` = the agent ID and `aud` = Tessera itself.
They identify the agent and become the `actor_token` in token exchange (Phase 1d).
An agent cannot get a token for an MCP server on its own.

The dev admin token is `dev-admin-token-change-me` (set in `docker-compose.yml`).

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
  ├─ policy (send_email rule)  denied ──► 403  {"error":"policy_denied"}
  ├─ decision log (jti, sub, client_id, act chain, tool, allow/deny, reason)
  └─ MCP SDK → tool handler (acts on the mailbox of the token's sub only)
```

- `GET /.well-known/oauth-protected-resource` publishes RFC 9728 metadata:
  `resource` = `http://localhost:9001` (the `aud` its tokens must carry) and
  `authorization_servers` = Tessera.
- The `insufficient_scope` 403 is the **step-up** signal: the client asks the
  user for the extra scope and retries. A policy denial is different: no
  WWW-Authenticate challenge, because more consent can't fix it.
- The send rule lives in Go for now (`mcp-servers/mail/internal/policy`, behind an
  `Engine` interface) and moves to OPA in Phase 3. Addresses must be plain
  (`sam@acme.com`; no display names) and the domain must be exactly `acme.com`.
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

## Development

```sh
make test      # unit tests (database tests skipped)
make test-all  # all tests, including database tests, against the Compose Postgres
make attacks   # attack suite against the running stack (make up first)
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
agent/                LLM agent + chat UI     (Phase 4)
dashboard/            admin dashboard         (Phase 5)
policies/             OPA/Rego policies       (Phase 3)
deploy/               Dockerfiles (Helm: stretch goal)
tests/attacks/        attack suite: every case must be rejected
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
| Prompt injection: poisoned email makes the agent send data outside `@acme.com` | 403 `policy_denied` |
| Agent reads another user's email | "not found" |
| Revoked agent at the real Mail server | 401 within ~1 s |

## Limitations

- Signing keys are stored in Postgres (PKCS#8), not in a KMS/HSM.
- The admin API uses a single static bearer token.
- No login rate limiting or account lockout, and no logout endpoint yet.
- No refresh tokens: when a 5-minute token expires, the app runs the login flow again (the session cookie makes this silent).
- Consent can be granted but not yet withdrawn.
- The Mail server shares the Postgres server (and role) with Tessera, in its own
  schema; in production it would have its own database and credentials.
- Introspection uses one shared bearer credential for all resource servers.
- Any active agent that obtains a user's token can exchange it (within the
  scope formula); there is no `may_act` binding of user tokens to specific agents yet.
- Revoking a single *user* token by `jti` doesn't revoke delegated tokens already
  derived from it (they still expire within 5 minutes); the agent kill switch does.
- The hash chain detects edits, deletions and reordering in the middle, but not
  deletion of the newest entries (no external anchor of the latest hash).
