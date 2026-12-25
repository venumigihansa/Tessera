-- Phase 1f: every agent has an accountable human (sponsor) and an expiry.

-- Offboarded users can't log in, sponsor agents, or keep tokens alive.
ALTER TABLE users ADD COLUMN offboarded_at TIMESTAMPTZ;

-- The sponsor replaces the free-text owner. Agents registered before this
-- migration are kept only if their owner names a real user; the rest have no
-- accountable human, so they are disabled (and can't be re-enabled).
ALTER TABLE agents ADD COLUMN sponsor TEXT REFERENCES users (id);
UPDATE agents SET sponsor = owner WHERE owner IN (SELECT id FROM users);
UPDATE agents SET status = 'disabled', updated_at = now() WHERE sponsor IS NULL;
ALTER TABLE agents ADD CONSTRAINT agents_active_needs_sponsor CHECK (sponsor IS NOT NULL OR status = 'disabled');
ALTER TABLE agents DROP COLUMN owner;
CREATE INDEX agents_sponsor ON agents (sponsor);

-- Agents don't outlive their purpose: an expired agent gets no tokens until
-- its sponsor recertifies it.
ALTER TABLE agents ADD COLUMN expires_at TIMESTAMPTZ NOT NULL DEFAULT now() + interval '90 days';
ALTER TABLE agents ADD COLUMN recertified_at TIMESTAMPTZ;
