-- Registered AI agents (OAuth clients that authenticate with private_key_jwt).
CREATE TABLE agents (
    id             TEXT        PRIMARY KEY,          -- also the OAuth client_id
    name           TEXT        NOT NULL UNIQUE,
    owner          TEXT        NOT NULL,
    public_jwk     JSONB       NOT NULL,             -- EC P-256 public key only
    scope_ceiling  TEXT[]      NOT NULL,             -- the most this agent may ever get
    status         TEXT        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Client assertion jti values already used, kept until they expire, so a
-- captured assertion cannot be replayed (RFC 7523 §3, item 7).
CREATE TABLE used_client_assertions (
    client_id   TEXT        NOT NULL,
    jti         TEXT        NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (client_id, jti)
);
CREATE INDEX used_client_assertions_expires_at ON used_client_assertions (expires_at);
