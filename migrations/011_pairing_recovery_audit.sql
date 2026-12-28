-- SB-X-01 / SB-HIST-01: known-device recovery + pending registration.
--
-- Existing rows are grandfathered as verified (DEFAULT 1): they were
-- registered under the old rules and must not suddenly become
-- unusable. New code-only first registrations are stored with
-- verified = 0 and cannot issue device tokens, register on a team
-- or sign until an administrator confirms them or a trusted
-- (administrator / device-token) upload replaces them.
ALTER TABLE device_pairings ADD COLUMN verified INTEGER NOT NULL DEFAULT 1;
ALTER TABLE devices ADD COLUMN pairing_verified INTEGER NOT NULL DEFAULT 1;

-- Which authorization tier locked this session to its UDID
-- (code_only / admin / admin_recovery / admin_confirmed /
-- device_token), so the second pairing type continues the same
-- tier instead of a leaked code completing a trusted session.
ALTER TABLE onboard_sessions ADD COLUMN pairing_authorization TEXT;
ALTER TABLE onboard_sessions ADD COLUMN pairing_authorized_udid TEXT;

-- Append-only audit trail for pairing stores, known-device
-- recovery overwrites (incl. old-token revocation counts),
-- pending registrations and administrator confirmations.
-- No pairing material or token plaintext is ever recorded.
CREATE TABLE IF NOT EXISTS pairing_audit_events (
    id           TEXT NOT NULL PRIMARY KEY,
    created_at   INTEGER NOT NULL,
    event        TEXT NOT NULL,
    udid         TEXT NOT NULL,
    pairing_type TEXT,
    actor_kind   TEXT NOT NULL,
    actor_id     TEXT,
    session_id   TEXT,
    detail       TEXT
);
CREATE INDEX IF NOT EXISTS idx_pairing_audit_udid_created
    ON pairing_audit_events(udid, created_at);
CREATE INDEX IF NOT EXISTS idx_pairing_audit_created
    ON pairing_audit_events(created_at);
