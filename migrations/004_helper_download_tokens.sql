-- Scoped onboard credentials (2026-12-27 fix round):
--   helper_token_hash: desktop-helper credential issued at pairing-code
--     verification; it may only read its session's sign state and
--     download the signed package. Hash only, short expiry.
--   download_token_hash: download-only token for the itms-services
--     install link, separate from the wizard session token so a leaked
--     install link cannot drive the wizard. Hash only.
ALTER TABLE onboard_sessions ADD COLUMN helper_token_hash TEXT;
ALTER TABLE onboard_sessions ADD COLUMN helper_token_expires_at INTEGER;
ALTER TABLE onboard_sessions ADD COLUMN download_token_hash TEXT;
