-- Desktop-helper admin tokens (小助手登录态, 2026-12-27).
-- Issued by POST /helper/api/login after the portal admin password
-- checks out; scoped to the helper API plus the wizard steps the
-- helper drives (see src/server/helper.rs). Only the sha256 hash is
-- kept. admin_hash_fp binds the token to the admin password hash in
-- force at issue time, so changing (or regenerating) the admin
-- password invalidates every outstanding helper token. Tokens expire
-- (30 days) and can be revoked individually (logout).
CREATE TABLE IF NOT EXISTS helper_admin_tokens (
    id            TEXT NOT NULL PRIMARY KEY,
    token_hash    TEXT NOT NULL UNIQUE,
    admin_hash_fp TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    last_used_at  INTEGER,
    revoked_at    INTEGER
);
