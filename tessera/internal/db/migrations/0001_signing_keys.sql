-- Tessera's ES256 signing keys.
-- NOTE: private keys are stored in the database (PKCS#8 DER), not in a KMS/HSM.
-- This is a documented limitation of the project; see README "Limitations".
CREATE TABLE signing_keys (
    kid          TEXT        PRIMARY KEY,           -- RFC 7638 JWK thumbprint
    alg          TEXT        NOT NULL CHECK (alg = 'ES256'),
    private_der  BYTEA       NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at   TIMESTAMPTZ                        -- NULL = still published in JWKS
);
