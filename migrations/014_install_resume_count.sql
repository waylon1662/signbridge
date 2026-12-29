-- Persisted install-resume (Range) counter: the in-memory limiter
-- reset on every restart, reopening the uncounted-resume channel.
ALTER TABLE onboard_sessions ADD COLUMN install_resume_count INTEGER NOT NULL DEFAULT 0;
