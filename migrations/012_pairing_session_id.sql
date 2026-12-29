-- Pairing batch membership by exact session association.
--
-- Previously a wizard session's pairing batch was scoped by
-- `updated_at >= session.created_at` (second resolution): a row
-- uploaded by a previous session within the same second could be
-- mistaken for this session's upload and complete its batch.
-- Rows now carry the uploading session's id; batch queries match
-- session_id exactly.
--
-- Historical rows keep session_id NULL: they belong to no wizard
-- session batch (fail-closed for completeness), while remaining
-- fully usable as stored pairings. Manual administrator
-- re-import also stores NULL. No data is rewritten or dropped,
-- so the migration is safe to run on any existing database and
-- a rollback to the previous build simply ignores the column.
ALTER TABLE device_pairings ADD COLUMN session_id TEXT;
CREATE INDEX IF NOT EXISTS idx_device_pairings_session
    ON device_pairings(udid, session_id);

-- Signed package identity for wizard/helper state (IF-05): the
-- helper distinguishes a fresh sign from a stale package by
-- signedAt/version/sha256/generation; sha256 is recorded at
-- completion so state polls never re-hash the package.
ALTER TABLE onboard_sessions ADD COLUMN signed_sha256 TEXT;
