-- 运维提醒（2026-12-27）：备份导出时间、AppID 用量快照存 ops_state；
-- jobs.attempts 记录续签自动重试次数，队列页/状态接口可查。
CREATE TABLE IF NOT EXISTS ops_state (
    key        TEXT NOT NULL PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
ALTER TABLE jobs ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE jobs ADD COLUMN last_attempt_at INTEGER;
