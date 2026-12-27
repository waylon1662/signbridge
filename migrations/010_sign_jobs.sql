-- Persist /sign + resign-sb jobs so a server restart does not lose
-- them: terminal jobs stay queryable/downloadable for the retention
-- window, queued/running jobs are resumed from their on-disk input
-- (upload: sign-jobs/<id>/input.ipa; sidebridge: the stored IPA).
-- dir/input paths are derived from the job id + kind at load time,
-- never trusted from the row.
CREATE TABLE IF NOT EXISTS sign_jobs (
    id                TEXT NOT NULL PRIMARY KEY,
    status            TEXT NOT NULL,
    error             TEXT,
    bundle_id         TEXT,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    kind              TEXT NOT NULL,
    udid              TEXT,
    confirm_cert_risk INTEGER NOT NULL DEFAULT 0,
    cancel_requested  INTEGER NOT NULL DEFAULT 0,
    cache_key         TEXT
);
CREATE INDEX IF NOT EXISTS idx_sign_jobs_udid_status
    ON sign_jobs(udid, status);
CREATE INDEX IF NOT EXISTS idx_sign_jobs_created
    ON sign_jobs(created_at);
