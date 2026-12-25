-- Phase 3: each decision records which policy made it (a hash of the policy
-- files; empty for decisions the policy wasn't asked about, e.g. a missing scope).
ALTER TABLE decisions ADD COLUMN policy_version TEXT NOT NULL DEFAULT '';

-- For the hourly send limit: allowed calls per agent and tool, by time.
CREATE INDEX decisions_rate ON decisions (client_id, tool, at) WHERE decision = 'allow';
