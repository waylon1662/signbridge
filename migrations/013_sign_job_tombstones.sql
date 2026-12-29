-- Durable delete intent for sign jobs (REV-15): deleting a
-- persisted sign-job row first records a tombstone, so if the row
-- delete itself fails (or the process dies before it lands) the
-- next startup removes the row instead of resuming a job that was
-- already deleted/purged/evicted. Tombstones are removed once the
-- row delete is confirmed; startup also prunes old ones.
CREATE TABLE IF NOT EXISTS sign_job_tombstones (
    id         TEXT NOT NULL PRIMARY KEY,
    deleted_at INTEGER NOT NULL
);
