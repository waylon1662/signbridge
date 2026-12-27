use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, AeadInPlace, KeyInit, Payload},
};
use rand::Rng;

const CONTEXT_MAGIC: &[u8] = b"SB2\0";

#[derive(Clone)]
pub struct Crypto {
    key: [u8; 32],
}

impl Crypto {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    /// Legacy no-AAD encryption. New callers must use
    /// [`Crypto::encrypt_with_context`] so a ciphertext cannot be
    /// transplanted into another table/row and still decrypt.
    pub fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        self.encrypt_inner(None, plaintext)
    }

    /// AES-256-GCM with the storage context (table/column/row identity)
    /// as AAD. Wire format: `SB2\0` magic + 12-byte nonce + ciphertext,
    /// distinguishable from the legacy nonce+ciphertext format.
    pub fn encrypt_with_context(&self, context: &str, plaintext: &[u8]) -> Vec<u8> {
        self.encrypt_inner(Some(context), plaintext)
    }

    fn encrypt_inner(&self, context: Option<&str>, plaintext: &[u8]) -> Vec<u8> {
        let key = Key::<Aes256Gcm>::from_slice(&self.key);
        let cipher = Aes256Gcm::new(key);
        let nonce_bytes: [u8; 12] = rand::thread_rng().gen();
        let nonce = Nonce::from_slice(&nonce_bytes);
        let payload = Payload {
            msg: plaintext,
            aad: context.map(|c| c.as_bytes()).unwrap_or(&[]),
        };
        let ciphertext = cipher.encrypt(nonce, payload).expect("encryption failure");
        let mut out = Vec::with_capacity(16 + ciphertext.len());
        if context.is_some() {
            out.extend_from_slice(CONTEXT_MAGIC);
        }
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        out
    }

    /// In-place variant for large buffers (backup container): `buf`
    /// holds plaintext on entry and `magic + nonce + ciphertext` on
    /// exit, without a second full-size copy.
    pub fn encrypt_in_place_with_context(&self, context: &str, buf: &mut Vec<u8>) {
        let key = Key::<Aes256Gcm>::from_slice(&self.key);
        let cipher = Aes256Gcm::new(key);
        let nonce_bytes: [u8; 12] = rand::thread_rng().gen();
        let nonce = Nonce::from_slice(&nonce_bytes);
        let tag = cipher
            .encrypt_in_place_detached(nonce, context.as_bytes(), buf)
            .expect("encryption failure");
        buf.extend_from_slice(&tag);
        let mut header = Vec::with_capacity(16);
        header.extend_from_slice(CONTEXT_MAGIC);
        header.extend_from_slice(&nonce_bytes);
        buf.splice(0..0, header);
    }

    /// In-place decrypt of a buffer produced by either format.
    /// Returns the plaintext range inside `buf` (legacy buffers keep
    /// their nonce prefix, context buffers their magic+nonce).
    pub fn decrypt_in_place_with_context(
        &self,
        context: &str,
        buf: &mut [u8],
    ) -> Result<std::ops::Range<usize>, aes_gcm::Error> {
        let (header_len, aad): (usize, &[u8]) = if buf.starts_with(CONTEXT_MAGIC) {
            (16, context.as_bytes())
        } else {
            (12, &[])
        };
        if buf.len() < header_len + 16 {
            return Err(aes_gcm::Error);
        }
        let nonce_start = header_len - 12;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&buf[nonce_start..header_len]);
        let key = Key::<Aes256Gcm>::from_slice(&self.key);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let body_len = buf.len() - header_len - 16;
        let (body, tag) = buf[header_len..].split_at_mut(body_len);
        let tag = aes_gcm::Tag::from_slice(tag);
        cipher.decrypt_in_place_detached(nonce, aad, body, tag)?;
        Ok(header_len..buf.len() - 16)
    }

    /// Derive a scoped bearer token from the server secret, e.g. the
    /// download-only install-link token for one onboard session. The
    /// plaintext is recomputed on demand; only its hash is stored, and
    /// it grants nothing beyond the scope named by `label`.
    pub fn derive_token(&self, label: &str, id: &str) -> String {
        // HMAC-SHA256 with length-prefixed label/id (bare
        // SHA256(key||label||id) is not a PRF construction).
        // NOTE: this changes derived values; onboard helper/install
        // tokens self-heal because issue/state re-store the hash.
        let mut msg = Vec::with_capacity(label.len() + id.len() + 16);
        msg.extend_from_slice(b"signbridge-derive-token-v2");
        for field in [label, id] {
            msg.extend_from_slice(&(field.len() as u64).to_be_bytes());
            msg.extend_from_slice(field.as_bytes());
        }
        hex::encode(hmac_sha256(&self.key, &msg))
    }

    /// Legacy decrypt (no AAD). Context-bound ciphertexts are
    /// rejected here so they cannot be read through the wrong path.
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
        if data.starts_with(CONTEXT_MAGIC) {
            return Err(aes_gcm::Error);
        }
        self.decrypt_inner(None, data)
    }

    /// Decrypt with the expected storage context. Legacy (pre-AAD)
    /// ciphertexts still decrypt so existing rows keep working; they
    /// are re-encrypted with AAD on next write/backup.
    pub fn decrypt_with_context(
        &self,
        context: &str,
        data: &[u8],
    ) -> Result<Vec<u8>, aes_gcm::Error> {
        if data.starts_with(CONTEXT_MAGIC) {
            self.decrypt_inner(Some(context), &data[CONTEXT_MAGIC.len()..])
        } else {
            self.decrypt_inner(None, data)
        }
    }

    fn decrypt_inner(
        &self,
        context: Option<&str>,
        data: &[u8],
    ) -> Result<Vec<u8>, aes_gcm::Error> {
        if data.len() < 12 {
            return Err(aes_gcm::Error);
        }
        let (nonce_bytes, ciphertext) = data.split_at(12);
        let key = Key::<Aes256Gcm>::from_slice(&self.key);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(nonce_bytes);
        cipher.decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: context.map(|c| c.as_bytes()).unwrap_or(&[]),
            },
        )
    }
}

/// HMAC-SHA256 (RFC 2104) built on the sha2 crate already in tree.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(key_block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(key_block.map(|b| b ^ 0x5c));
    outer.update(inner_hash);
    outer.finalize().into()
}

/// PBKDF2-HMAC-SHA256, 32-byte output (RFC 8018). Used for the admin
/// password hash and the backup-export key; replaces the old iterated
/// plain-SHA256 construction (kept only to verify legacy hashes).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iterations = iterations.max(1);
    let mut block = Vec::with_capacity(salt.len() + 4);
    block.extend_from_slice(salt);
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out
}

/// AAD contexts binding ciphertexts to their storage location.
pub fn ctx_account_session(apple_id: &str) -> String {
    format!("apple_accounts.session_blob:{}", apple_id.trim().to_lowercase())
}
pub fn ctx_device_pairing(udid: &str) -> String {
    format!("devices.pairing_blob:{}", udid.trim().to_uppercase())
}
pub fn ctx_pairing(udid: &str, pairing_type: &str) -> String {
    format!(
        "device_pairings.pairing_blob:{}:{}",
        udid.trim().to_uppercase(),
        pairing_type
    )
}
pub fn ctx_onboard_pairing(session_id: &str) -> String {
    format!("onboard_sessions.pairing_blob:{session_id}")
}
pub fn ctx_storage(key: &str) -> String {
    format!("sideload_storage:{key}")
}

#[cfg(test)]
mod kdf_tests {
    use super::*;

    #[test]
    fn pbkdf2_rfc_vector() {
        // RFC 7914 PBKDF2-HMAC-SHA256 test vector, c=1, dkLen=32.
        let dk = pbkdf2_hmac_sha256(b"password", b"salt", 1);
        assert_eq!(
            hex::encode(dk),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 2);
        assert_eq!(
            hex::encode(dk2),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn aad_binds_context_and_legacy_still_reads() {
        let c = Crypto::new([7u8; 32]);
        let sealed = c.encrypt_with_context("devices.pairing_blob:ABC", b"pairing");
        assert_eq!(
            c.decrypt_with_context("devices.pairing_blob:ABC", &sealed)
                .unwrap(),
            b"pairing"
        );
        // Transplanted to another row/table: must not decrypt.
        assert!(c
            .decrypt_with_context("devices.pairing_blob:XYZ", &sealed)
            .is_err());
        assert!(c
            .decrypt_with_context("apple_accounts.session_blob:a@b.c", &sealed)
            .is_err());
        assert!(c.decrypt(&sealed).is_err());
        // Legacy rows remain readable through the context path.
        let legacy = c.encrypt(b"old");
        assert_eq!(
            c.decrypt_with_context("devices.pairing_blob:ABC", &legacy)
                .unwrap(),
            b"old"
        );
        // In-place round trip, both formats.
        let mut buf = b"hello backup".to_vec();
        c.encrypt_in_place_with_context("sbbk-container", &mut buf);
        let range = c
            .decrypt_in_place_with_context("sbbk-container", &mut buf)
            .unwrap();
        assert_eq!(&buf[range], b"hello backup");
        let mut legacy_buf = c.encrypt(b"legacy backup");
        let range = c
            .decrypt_in_place_with_context("sbbk-container", &mut legacy_buf)
            .unwrap();
        assert_eq!(&legacy_buf[range], b"legacy backup");
    }
}
