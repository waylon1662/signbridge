-- SideBridge direct mode (免回环直连 + 回环双留, 2026-12-27).
-- Pairing files are stored per UDID and per type (lockdown for direct,
-- rppairing for loopback), AES-GCM encrypted with the server secret key.
CREATE TABLE IF NOT EXISTS device_pairings (
    udid         TEXT NOT NULL,
    pairing_type TEXT NOT NULL CHECK (pairing_type IN ('lockdown', 'rppairing')),
    pairing_blob BLOB NOT NULL,
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (udid, pairing_type)
);

-- Device tokens for public-HTTPS API auth. Only the sha256 hash is kept;
-- re-issuing rotates the token for that UDID.
CREATE TABLE IF NOT EXISTS device_tokens (
    udid         TEXT NOT NULL PRIMARY KEY,
    token_hash   TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER,
    revoked_at   INTEGER
);

-- Last server-side SideBridge self-sign, for expiry reporting
-- (free certificates last ~7 days; the client re-signs before expiry).
CREATE TABLE IF NOT EXISTS sb_resign (
    udid           TEXT NOT NULL PRIMARY KEY,
    bundle_id      TEXT,
    last_signed_at INTEGER NOT NULL
);

-- Wizard pairing-code status flow: waiting -> code verified
-- (完成请上传) -> pairing uploaded -> next step.
ALTER TABLE onboard_sessions ADD COLUMN code_verified_at INTEGER;
ALTER TABLE onboard_sessions ADD COLUMN code_used_at INTEGER;
