# Tessera — Agent ID

An OAuth 2.1 authorization server for AI agents. It lets an agent act for a user against MCP servers using scoped, delegated, short-lived tokens that can be revoked.

> Status: Phases **0** (setup), **1a** (keys, token format, discovery), **1b** (agent registry, agent login) and **1c** (user login and consent) are complete. See `tessera.pdf` for the full plan.

## Quick start

```sh
make up        # docker compose up --build -d (Postgres + Tessera)
make health    # curl /healthz and /readyz
make down
```

Postgres is published on host port **5433**; set `POSTGRES_PORT` to change it.
Tessera listens on **:8080**.

| Endpoint   | Purpose                                  |
|------------|------------------------------------------|
| `/healthz` | Liveness: the process is serving         |
| `/readyz`  | Readiness: Postgres is reachable         |
| `/.well-known/oauth-authorization-server` | Discovery metadata (RFC 8414) |
| `/.well-known/jwks.json` | Public signing keys (ES256, `kid` = RFC 7638 thumbprint) |
| `GET /authorize` | User login and consent: authorization code flow with PKCE (S256) |
| `POST /token` | Token endpoint: `authorization_code` (users) and `client_credentials` with `private_key_jwt` (agents) |
| `/admin/agents` | Agent registry (bearer `TESSERA_ADMIN_TOKEN`) |

On first start Tessera applies database migrations and generates its ES256
signing key; later starts reuse the stored key. The issuer URL (the `iss` claim)
is set with `TESSERA_ISSUER` (default `http://localhost:8080`).

The metadata advertises only what Tessera implements. Token exchange (1d) and
revocation/introspection (1e) are added to it when they are built, and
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
| `POST /admin/agents/{id}/disable`, `.../enable` | block / unblock logins |
| `DELETE /admin/agents/{id}` | remove |

Agent tokens have `sub` = `client_id` = the agent ID and `aud` = Tessera itself.
They identify the agent and become the `actor_token` in token exchange (Phase 1d).
An agent cannot get a token for an MCP server on its own.

The dev admin token is `dev-admin-token-change-me` (set in `docker-compose.yml`).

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
pkg/tokencheck/       shared access-token validator (RFC 9068 / RFC 8725)
mcp-servers/mail      Mail MCP server         (Phase 2)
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

## Limitations

- Signing keys are stored in Postgres (PKCS#8), not in a KMS/HSM.
- The admin API uses a single static bearer token.
- No login rate limiting or account lockout, and no logout endpoint yet.
- No refresh tokens: when a 5-minute token expires, the app runs the login flow again (the session cookie makes this silent).
- Consent can be granted but not yet withdrawn.
