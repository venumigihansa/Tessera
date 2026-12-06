# Tessera — Agent ID

An OAuth 2.1 authorization server for AI agents. It lets an agent act for a user against MCP servers using scoped, delegated, short-lived tokens that can be revoked.

> Status: Phases **0** (setup), **1a** (keys, token format, discovery) and **1b** (agent registry, agent login) are complete. See `tessera.pdf` for the full plan.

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
| `POST /token` | Token endpoint. Supports `client_credentials` with `private_key_jwt` (RFC 7523) |
| `/admin/agents` | Agent registry (bearer `TESSERA_ADMIN_TOKEN`) |

On first start Tessera applies database migrations and generates its ES256
signing key; later starts reuse the stored key. The issuer URL (the `iss` claim)
is set with `TESSERA_ISSUER` (default `http://localhost:8080`).

The metadata already advertises `/authorize`, `/revoke` and `/introspect`;
those endpoints arrive in Phases 1c–1e.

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
mcp-servers/calendar  Calendar MCP server     (Phase 2)
agent/                LLM agent + chat UI     (Phase 3)
dashboard/            admin dashboard         (Phase 4)
deploy/               Dockerfiles, Helm (Phase 5)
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

## Limitations

- Signing keys are stored in Postgres (PKCS#8), not in a KMS/HSM.
- The admin API uses a single static bearer token.
