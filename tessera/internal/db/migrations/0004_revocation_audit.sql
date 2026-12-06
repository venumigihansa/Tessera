-- Kill switch: every token involving the agent issued at or before this time
-- is dead (agent tokens, and delegated tokens with the agent in their act chain).
ALTER TABLE agents ADD COLUMN tokens_revoked_at TIMESTAMPTZ;

-- Individually revoked tokens (RFC 7009), kept until they would expire anyway.
CREATE TABLE revoked_tokens (
    jti         TEXT        PRIMARY KEY,
    revoked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    reason      TEXT        NOT NULL
);
CREATE INDEX revoked_tokens_expires_at ON revoked_tokens (expires_at);

-- Tessera's own decisions (issue, exchange, deny, revoke), hash-chained:
-- each row's hash covers its content and the previous row's hash, so editing
-- or deleting a row breaks the chain (`tessera audit verify`).
-- actors and details are TEXT, not JSONB, so the exact hashed bytes are kept.
CREATE TABLE audit_log (
    id         BIGSERIAL   PRIMARY KEY,
    at         TIMESTAMPTZ NOT NULL,
    event      TEXT        NOT NULL,
    decision   TEXT        NOT NULL,
    jti        TEXT        NOT NULL DEFAULT '',
    sub        TEXT        NOT NULL DEFAULT '',
    client_id  TEXT        NOT NULL DEFAULT '',
    actors     TEXT        NOT NULL DEFAULT '[]',
    reason     TEXT        NOT NULL DEFAULT '',
    details    TEXT        NOT NULL DEFAULT '{}',
    prev_hash  TEXT        NOT NULL,
    hash       TEXT        NOT NULL
);
CREATE INDEX audit_log_jti ON audit_log (jti);
