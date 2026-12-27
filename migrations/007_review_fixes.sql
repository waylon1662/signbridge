-- Review-fix round (2026-12-28): uniqueness + expiry + orphan safety.

-- ops_state is created by migration, not lazily by ops.rs DDL.
CREATE TABLE IF NOT EXISTS ops_state (
    key        TEXT NOT NULL PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

-- One active (queued/running) job per app, enforced by the DB so
-- scheduler + manual refresh cannot double-enqueue in a race.
-- Pre-existing duplicates: keep the newest, fail the rest.
UPDATE jobs SET status = 'failed',
       error = '重复任务已清理（同应用已有排队/运行中的任务）',
       finished_at = CAST(strftime('%s', 'now') AS INTEGER)
WHERE status IN ('queued', 'running')
  AND rowid NOT IN (
      SELECT MAX(rowid) FROM jobs
      WHERE status IN ('queued', 'running') GROUP BY app_id
  );
CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_one_active_per_app
    ON jobs(app_id) WHERE status IN ('queued', 'running');

-- Pairing codes and wizard credentials are lookup keys: unique.
-- Dedupe first (keep newest session per code), expired rows included.
DELETE FROM onboard_sessions
WHERE rowid NOT IN (SELECT MAX(rowid) FROM onboard_sessions GROUP BY code_hash);
CREATE UNIQUE INDEX IF NOT EXISTS idx_onboard_code_hash
    ON onboard_sessions(code_hash);
DELETE FROM onboard_sessions
WHERE rowid NOT IN (SELECT MAX(rowid) FROM onboard_sessions GROUP BY token_hash);
CREATE UNIQUE INDEX IF NOT EXISTS idx_onboard_token_hash
    ON onboard_sessions(token_hash);
CREATE UNIQUE INDEX IF NOT EXISTS idx_onboard_helper_token_hash
    ON onboard_sessions(helper_token_hash) WHERE helper_token_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_onboard_download_token_hash
    ON onboard_sessions(download_token_hash) WHERE download_token_hash IS NOT NULL;

-- Install-link download accounting + signing time (expiry hints).
ALTER TABLE onboard_sessions ADD COLUMN install_downloads INTEGER NOT NULL DEFAULT 0;
ALTER TABLE onboard_sessions ADD COLUMN signed_at INTEGER;

-- Device tokens expire (365 days from issue; backfill legacy rows).
ALTER TABLE device_tokens ADD COLUMN expires_at INTEGER;
UPDATE device_tokens SET expires_at = created_at + 365 * 86400
WHERE expires_at IS NULL;
DELETE FROM device_tokens
WHERE rowid NOT IN (SELECT MAX(rowid) FROM device_tokens GROUP BY token_hash);
CREATE UNIQUE INDEX IF NOT EXISTS idx_device_tokens_hash
    ON device_tokens(token_hash);
