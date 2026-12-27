-- Review-fix round 3 (2026-12-28).

-- Explicit primary Apple account (previously "earliest row wins"
-- implicitly). Backfill: earliest account becomes primary.
ALTER TABLE apple_accounts ADD COLUMN is_primary INTEGER NOT NULL DEFAULT 0;
UPDATE apple_accounts SET is_primary = 1
WHERE rowid = (SELECT MIN(rowid) FROM apple_accounts);

-- Scheduler stale marking: an app missing from a device's installed
-- list is marked stale and only deleted after consecutive
-- confirmations, never on a single incomplete list.
ALTER TABLE apps ADD COLUMN stale_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE apps ADD COLUMN stale_since INTEGER;

-- Onboard signing start (stuck-signing recovery) + signed IPA
-- version captured at sign time (manifest must not re-read the
-- unsigned upload).
ALTER TABLE onboard_sessions ADD COLUMN sign_started_at INTEGER;
ALTER TABLE onboard_sessions ADD COLUMN signed_version TEXT;

-- Derived helper/install tokens become revocable: bumping the
-- version changes the derived token, invalidating issued copies.
ALTER TABLE onboard_sessions ADD COLUMN helper_token_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE onboard_sessions ADD COLUMN install_token_version INTEGER NOT NULL DEFAULT 1;
