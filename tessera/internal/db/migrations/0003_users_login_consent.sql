-- People who log in and delegate to agents. (1f will make each agent's
-- sponsor a foreign key to this table.)
CREATE TABLE users (
    id             TEXT        PRIMARY KEY,
    username       TEXT        NOT NULL UNIQUE,
    display_name   TEXT        NOT NULL,
    email          TEXT        NOT NULL UNIQUE,
    password_hash  TEXT        NOT NULL,            -- bcrypt
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Pre-registered OAuth clients (the apps users log in through).
-- Public clients: no secret, PKCE is mandatory.
CREATE TABLE clients (
    id              TEXT        PRIMARY KEY,
    name            TEXT        NOT NULL,
    redirect_uris   TEXT[]      NOT NULL,           -- matched exactly (RFC 9700)
    allowed_scopes  TEXT[]      NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Browser login sessions. Only a hash of the cookie value is stored.
CREATE TABLE sessions (
    id_hash     BYTEA       PRIMARY KEY,
    user_id     TEXT        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);

-- What each user has agreed to let each client do.
CREATE TABLE consents (
    user_id     TEXT        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client_id   TEXT        NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    scopes      TEXT[]      NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, client_id)
);

-- Authorization codes: short-lived, single-use. Only a hash of the code is stored.
CREATE TABLE auth_codes (
    code_hash       BYTEA       PRIMARY KEY,
    client_id       TEXT        NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
    user_id         TEXT        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    redirect_uri    TEXT        NOT NULL,
    scopes          TEXT[]      NOT NULL,
    resource        TEXT        NOT NULL,          -- becomes the token's aud (RFC 8707)
    code_challenge  TEXT        NOT NULL,          -- PKCE S256
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    used_at         TIMESTAMPTZ,                   -- set on first redemption
    issued_jti      TEXT                           -- token issued from it (for revocation on reuse, 1e)
);
CREATE INDEX auth_codes_expires_at ON auth_codes (expires_at);
