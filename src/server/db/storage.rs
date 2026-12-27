use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::prelude::*;
use isideload::util::storage::SideloadingStorage;
use sqlx::SqlitePool;

use crate::server::crypto::Crypto;

/// Sideload storage backed by SQLite, scoped per account prefix.
/// Values (anisette state, cached xcode token, signing certificate
/// and private key material) are AES-GCM encrypted at rest with the
/// server secret, stored as `enc:v1:<base64>`. Legacy plaintext rows
/// are read as-is and re-encrypted in place on load.
pub struct DbStorage {
    prefix: String,
    pool: SqlitePool,
    crypto: Crypto,
    cache: Arc<Mutex<HashMap<String, String>>>,
}

const ENC_PREFIX: &str = "enc:v1:";

impl DbStorage {
    pub async fn load(pool: SqlitePool, prefix: &str, crypto: &Crypto) -> sqlx::Result<Self> {
        // Prefix is a hex digest; still escape LIKE wildcards and
        // anchor on the '/' separator so one account's rows can
        // never bleed into another's cache.
        let pattern = format!(
            "{}/%",
            prefix.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
        );
        let rows = sqlx::query(
            "SELECT key, value FROM sideload_storage WHERE key LIKE ? ESCAPE '\\'",
        )
        .bind(&pattern)
        .fetch_all(&pool)
        .await?;

        let mut cache: HashMap<String, String> = HashMap::new();
        for row in rows {
            use sqlx::Row;
            let key: String = row.get("key");
            let value: String = row.get("value");
            if let Some(encoded) = value.strip_prefix(ENC_PREFIX) {
                match BASE64_STANDARD
                    .decode(encoded)
                    .ok()
                    .and_then(|bytes| crypto.decrypt(&bytes).ok())
                    .and_then(|plain| String::from_utf8(plain).ok())
                {
                    Some(plain) => {
                        cache.insert(key, plain);
                    }
                    None => {
                        // Wrong secret or corrupt row: surface as
                        // missing so callers re-provision instead of
                        // trusting garbage.
                        tracing::warn!(
                            "sideload_storage row {} undecryptable; treating as missing",
                            crate::server::auth::mask_tail(&key)
                        );
                    }
                }
            } else {
                // Legacy plaintext: keep usable, re-encrypt in place.
                let encrypted = format!(
                    "{ENC_PREFIX}{}",
                    BASE64_STANDARD.encode(crypto.encrypt(value.as_bytes()))
                );
                let _ = sqlx::query(
                    "UPDATE sideload_storage SET value = ? WHERE key = ? AND value = ?",
                )
                .bind(&encrypted)
                .bind(&key)
                .bind(&value)
                .execute(&pool)
                .await;
                cache.insert(key, value);
            }
        }

        Ok(Self {
            prefix: prefix.to_string(),
            pool,
            crypto: crypto.clone(),
            cache: Arc::new(Mutex::new(cache)),
        })
    }

    fn scoped_key(&self, key: &str) -> String {
        format!("{}/{}", self.prefix, key)
    }

    fn write_through(&self, key: &str, value: Option<&str>) -> Result<(), rootcause::Report> {
        let pool = self.pool.clone();
        let key = key.to_string();
        let value = value.map(|v| {
            format!(
                "{ENC_PREFIX}{}",
                BASE64_STANDARD.encode(self.crypto.encrypt(v.as_bytes()))
            )
        });

        let join = std::thread::spawn(move || -> Result<(), String> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("build runtime: {e}"))?;
            rt.block_on(async move {
                if let Some(v) = value {
                    sqlx::query(
                        "INSERT INTO sideload_storage (key, value) VALUES (?, ?) \
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    )
                    .bind(&key)
                    .bind(&v)
                    .execute(&pool)
                    .await
                    .map(|_| ())
                } else {
                    sqlx::query("DELETE FROM sideload_storage WHERE key = ?")
                        .bind(&key)
                        .execute(&pool)
                        .await
                        .map(|_| ())
                }
                .map_err(|e| format!("sqlx: {e}"))
            })
        });

        join.join()
            .map_err(|_| rootcause::report!("DbStorage write thread panicked"))?
            .map_err(|e| rootcause::report!("DbStorage write-through failed: {e}"))?;

        Ok(())
    }
}

impl SideloadingStorage for DbStorage {
    fn store(&self, key: &str, value: &str) -> Result<(), rootcause::Report> {
        let scoped = self.scoped_key(key);
        // Write through first: a failed DB write must not leave the
        // cache claiming a value that was never persisted.
        self.write_through(&scoped, Some(value))?;
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        cache.insert(scoped, value.to_string());
        Ok(())
    }

    fn retrieve(&self, key: &str) -> Result<Option<String>, rootcause::Report> {
        let scoped = self.scoped_key(key);
        let cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        Ok(cache.get(&scoped).cloned())
    }

    fn delete(&self, key: &str) -> Result<bool, rootcause::Report> {
        let scoped = self.scoped_key(key);
        self.write_through(&scoped, None)?;
        let mut cache = self.cache.lock().unwrap_or_else(|p| p.into_inner());
        Ok(cache.remove(&scoped).is_some())
    }
}
