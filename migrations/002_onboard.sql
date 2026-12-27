-- SideBridge first-run onboarding wizard (小助手上传配对文件 -> 网页向导).
-- Sessions are short-lived; pairing_blob is AES-GCM encrypted with the
-- server secret key, same as devices.pairing_blob.
CREATE TABLE IF NOT EXISTS onboard_sessions (
    id                  TEXT NOT NULL PRIMARY KEY,
    token_hash          TEXT NOT NULL,
    code_hash           TEXT NOT NULL,
    step                TEXT NOT NULL DEFAULT 'created',
    pairing_blob        BLOB,
    udid                TEXT,
    device_name         TEXT,
    ts_ip               TEXT,
    ts_node_id          TEXT,
    ts_hostname         TEXT,
    bundle_id           TEXT,
    error               TEXT,
    probe_status        TEXT,
    created_at          INTEGER NOT NULL,
    expires_at          INTEGER NOT NULL,
    pairing_uploaded_at INTEGER
);

-- Remembered UDID <-> Tailscale node mapping so repeat onboarding /
-- IP refresh does not need to probe again.
CREATE TABLE IF NOT EXISTS device_ts_map (
    udid       TEXT NOT NULL PRIMARY KEY,
    ts_node_id TEXT,
    ts_ip      TEXT,
    hostname   TEXT,
    updated_at INTEGER NOT NULL
);
