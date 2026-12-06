-- The Mail MCP server's own data. Fake mail for the demo: nothing is ever
-- delivered outside this database.

CREATE TABLE mailboxes (
    user_id TEXT PRIMARY KEY,           -- Tessera user ID (the token's sub)
    address TEXT NOT NULL UNIQUE        -- e.g. alice@acme.com
);

CREATE TABLE emails (
    id          TEXT PRIMARY KEY,
    owner       TEXT NOT NULL REFERENCES mailboxes (user_id) ON DELETE CASCADE,
    folder      TEXT NOT NULL CHECK (folder IN ('inbox', 'sent', 'drafts')),
    from_addr   TEXT NOT NULL,
    to_addrs    TEXT[] NOT NULL,
    subject     TEXT NOT NULL,
    body        TEXT NOT NULL,
    unread      BOOLEAN NOT NULL DEFAULT false,
    in_reply_to TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX emails_owner_folder ON emails (owner, folder, created_at DESC);

-- The Mail server's decision log: every tools/call it allowed or denied,
-- tagged with the token's jti, sub and act chain (joinable with Tessera's
-- audit_log on jti).
CREATE TABLE decisions (
    id        BIGSERIAL PRIMARY KEY,
    at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    jti       TEXT NOT NULL,
    sub       TEXT NOT NULL,
    client_id TEXT NOT NULL,
    actors    TEXT[] NOT NULL,          -- act chain, nearest actor first
    tool      TEXT NOT NULL,
    decision  TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
    reason    TEXT NOT NULL,
    details   JSONB NOT NULL DEFAULT '{}'
);
CREATE INDEX decisions_jti ON decisions (jti);
