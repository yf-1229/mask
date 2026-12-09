//! A sealed JSON object: passphrase-sealed, tamper-evident, no expiry attached.
//!
//! This is the cryptographic building block the vault is built on
//! (`crate::vault`): the mapping table and any sealed original are
//! [`SealedBox`]es, and a wrong passphrase or a tampered blob fails
//! authentication instead of half-opening.
//!
//! Format (v1):
//! ```json
//! {"kdf": {"name": "argon2id", "salt": "<b64>", "opslimit": 3, "memlimit": 268435456},
//!  "boxed": "<b64 of nonce || XSalsa20-Poly1305 tag || ciphertext>"}
//! ```
//!
//! - key derivation: argon2id from the passphrase (libsodium parameters)
//! - encryption: XSalsa20-Poly1305 (authenticated)
//! - the box carries its own KDF parameters, so a future release can raise the
//!   cost without invalidating files sealed today
//!
//! The wire format matches PyNaCl's `SecretBox` (nonce || MAC || ciphertext) and
//! libsodium's argon2id KDF. A copy of a sealed file is offline-attackable: the
//! argon2id cost and the passphrase strength are what bound that, which is why
//! the defaults are moderate-grade rather than cheap.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use xsalsa20poly1305::aead::{AeadInPlace, KeyInit};
use xsalsa20poly1305::{Nonce, Tag, XSalsa20Poly1305};

pub const KDF_SALT_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 24;
pub const TAG_BYTES: usize = 16;
pub const KEY_BYTES: usize = 32;

/// Envelope for the work a container may ask this build to do.
///
/// A file carries its own KDF cost so that raising it never invalidates old
/// files — but that makes the number reader-side work chosen by whoever wrote
/// the file, paid *before* the tag is verified. Only a floor is not enough:
/// argon2's own ceiling is `u32::MAX` blocks (~4 TiB of memory) and
/// `u32::MAX` passes, which is a file-triggered allocation and a core for as
/// long as it runs. So a container outside this envelope is refused instead of
/// paid for. Sealing stays at [`KdfParams::MODERATE`], well inside it.
pub const MAX_KDF_OPSLIMIT: u32 = 8;
pub const MAX_KDF_MEMLIMIT: u64 = 1024 * 1024 * 1024;
/// Largest base64 container this build decodes (≈384 MiB of ciphertext).
pub const MAX_BOXED_B64: usize = 512 * 1024 * 1024;

/// argon2id cost. Moderate-grade (~256 MiB, ~0.3 s per seal/open): sealing is
/// rare and cheap to repeat, and this is the only thing slowing offline
/// passphrase guessing against a copied file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub opslimit: u32,
    /// Memory in bytes (libsodium `memlimit`).
    pub memlimit: u64,
}

impl KdfParams {
    pub const MODERATE: KdfParams = KdfParams {
        opslimit: 3,
        memlimit: 256 * 1024 * 1024,
    };

    /// Deliberately cheap parameters for tests. Never use in production.
    pub const TESTING: KdfParams = KdfParams {
        opslimit: 1,
        memlimit: 16 * 1024 * 1024,
    };
}

impl Default for KdfParams {
    fn default() -> Self {
        KdfParams::MODERATE
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfDescriptor {
    pub name: String,
    pub salt: String,
    pub opslimit: u32,
    pub memlimit: u64,
}

#[derive(Debug)]
pub enum UnsealError {
    /// Wrong passphrase or tampered ciphertext.
    Crypto,
    /// Malformed box.
    Malformed(String),
}

impl fmt::Display for UnsealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UnsealError::Crypto => write!(f, "wrong passphrase or corrupted data"),
            UnsealError::Malformed(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for UnsealError {}

#[derive(Debug)]
pub enum SealError {
    EmptyPassphrase,
    Crypto(String),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::EmptyPassphrase => write!(f, "passphrase must not be empty"),
            SealError::Crypto(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for SealError {}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_bytes(n: usize) -> Result<Vec<u8>, SealError> {
    let mut buf = vec![0u8; n];
    getrandom::getrandom(&mut buf).map_err(|e| SealError::Crypto(e.to_string()))?;
    Ok(buf)
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    opslimit: u32,
    memlimit: u64,
) -> Result<[u8; KEY_BYTES], UnsealError> {
    let m_cost = memlimit / 1024;
    if !(8..=u32::MAX as u64).contains(&m_cost) {
        return Err(UnsealError::Malformed("unsupported kdf cost".into()));
    }
    if memlimit > MAX_KDF_MEMLIMIT || opslimit > MAX_KDF_OPSLIMIT {
        return Err(UnsealError::Malformed(format!(
            "kdf cost outside this build's envelope (memlimit {memlimit}, opslimit {opslimit})"
        )));
    }
    let params = Params::new(m_cost as u32, opslimit, 1, Some(KEY_BYTES))
        .map_err(|e| UnsealError::Malformed(format!("unsupported kdf parameters: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_BYTES];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| UnsealError::Malformed(format!("key derivation failed: {e}")))?;
    Ok(key)
}

/// A sealed JSON object with no expiry attached: the cryptographic building
/// block shared by the vault's table and its sealed originals.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedBox {
    pub kdf: KdfDescriptor,
    pub boxed: String,
}

/// Encrypt a JSON object under a passphrase with explicit KDF cost.
pub fn box_seal(
    object: &Map<String, Value>,
    passphrase: &str,
    params: KdfParams,
) -> Result<SealedBox, SealError> {
    if passphrase.is_empty() {
        return Err(SealError::EmptyPassphrase);
    }
    let salt = random_bytes(KDF_SALT_BYTES)?;
    let key = derive_key(passphrase, &salt, params.opslimit, params.memlimit)
        .map_err(|e| SealError::Crypto(e.to_string()))?;
    let plaintext = serde_json::to_vec(&Value::Object(object.clone()))
        .map_err(|e| SealError::Crypto(e.to_string()))?;

    let cipher =
        XSalsa20Poly1305::new_from_slice(&key).map_err(|e| SealError::Crypto(e.to_string()))?;
    let nonce_bytes = random_bytes(NONCE_BYTES)?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut buffer = plaintext;
    let tag = cipher
        .encrypt_in_place_detached(nonce, b"", &mut buffer)
        .map_err(|e| SealError::Crypto(e.to_string()))?;

    let mut boxed = Vec::with_capacity(NONCE_BYTES + TAG_BYTES + buffer.len());
    boxed.extend_from_slice(&nonce_bytes);
    boxed.extend_from_slice(tag.as_slice());
    boxed.extend_from_slice(&buffer);

    Ok(SealedBox {
        kdf: KdfDescriptor {
            name: "argon2id".to_string(),
            salt: B64.encode(&salt),
            opslimit: params.opslimit,
            memlimit: params.memlimit,
        },
        boxed: B64.encode(&boxed),
    })
}

/// Decrypt a [`SealedBox`] back to its JSON payload.
pub fn box_open(kdf: &KdfDescriptor, boxed: &str, passphrase: &str) -> Result<Value, UnsealError> {
    if kdf.name != "argon2id" {
        return Err(UnsealError::Malformed("unsupported kdf".into()));
    }
    // Cap before decoding: the file's length must not decide the allocation.
    if boxed.len() > MAX_BOXED_B64 {
        return Err(UnsealError::Malformed(format!(
            "sealed container too large ({} base64 bytes, limit {MAX_BOXED_B64})",
            boxed.len()
        )));
    }
    let salt = B64
        .decode(&kdf.salt)
        .map_err(|e| UnsealError::Malformed(format!("bad salt: {e}")))?;
    let raw = B64
        .decode(boxed)
        .map_err(|e| UnsealError::Malformed(format!("bad ciphertext: {e}")))?;
    if raw.len() < NONCE_BYTES + TAG_BYTES {
        return Err(UnsealError::Malformed("ciphertext too short".into()));
    }
    let key = derive_key(passphrase, &salt, kdf.opslimit, kdf.memlimit)?;
    let cipher = XSalsa20Poly1305::new_from_slice(&key).expect("32-byte key");
    let nonce = Nonce::from_slice(&raw[..NONCE_BYTES]);
    let tag = Tag::from_slice(&raw[NONCE_BYTES..NONCE_BYTES + TAG_BYTES]);
    let mut buffer = raw[NONCE_BYTES + TAG_BYTES..].to_vec();
    cipher
        .decrypt_in_place_detached(nonce, b"", &mut buffer, tag)
        .map_err(|_| UnsealError::Crypto)?;
    serde_json::from_slice(&buffer).map_err(|e| UnsealError::Malformed(format!("bad payload: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn payload() -> Map<String, Value> {
        let mut object = Map::new();
        object.insert("v".to_string(), json!(1));
        object.insert("token".to_string(), json!("⟦人名7⟧"));
        object.insert("value".to_string(), json!("山田太郎"));
        object
    }

    const PASS: &str = "correct horse battery staple";

    #[test]
    fn seal_open_roundtrip() {
        let object = payload();
        let sealed = box_seal(&object, PASS, KdfParams::TESTING).expect("seals");
        let opened = box_open(&sealed.kdf, &sealed.boxed, PASS).expect("opens");
        assert_eq!(opened, Value::Object(object));
        // The KDF cost travels with the box, so a box sealed cheaply still
        // opens on a host configured for the moderate cost.
        assert_eq!(sealed.kdf.opslimit, KdfParams::TESTING.opslimit);
        assert_eq!(sealed.kdf.memlimit, KdfParams::TESTING.memlimit);
    }

    /// The container carries its own KDF cost, and that cost is paid *before*
    /// the tag is verified. Without a ceiling the file decides the allocation:
    /// argon2's own limit is `u32::MAX` blocks, about 4 TiB of memory.
    #[test]
    fn a_container_cannot_choose_its_own_work() {
        let boxed = B64.encode(vec![0u8; NONCE_BYTES + TAG_BYTES + 4]);
        let salt = B64.encode([7u8; KDF_SALT_BYTES]);
        for (opslimit, memlimit) in [
            (1, MAX_KDF_MEMLIMIT + 1024),
            (MAX_KDF_OPSLIMIT + 1, KdfParams::TESTING.memlimit),
            (1, (u32::MAX as u64 + 1) * 1024),
        ] {
            let kdf = KdfDescriptor {
                name: "argon2id".to_string(),
                salt: salt.clone(),
                opslimit,
                memlimit,
            };
            let error = box_open(&kdf, &boxed, PASS).expect_err("refused before deriving");
            assert!(
                matches!(error, UnsealError::Malformed(_)),
                "{opslimit}/{memlimit}: {error:?}"
            );
        }
        // The envelope is above what this build writes, so every file mask
        // seals stays inside it.
        const { assert!(KdfParams::MODERATE.memlimit <= MAX_KDF_MEMLIMIT) };
        const { assert!(KdfParams::MODERATE.opslimit <= MAX_KDF_OPSLIMIT) };
    }

    #[test]
    fn wrong_passphrase_is_a_crypto_error() {
        let sealed = box_seal(&payload(), PASS, KdfParams::TESTING).expect("seals");
        let error = box_open(&sealed.kdf, &sealed.boxed, "wrong").expect_err("refuses");
        assert!(matches!(error, UnsealError::Crypto), "{error:?}");
    }

    #[test]
    fn tampered_ciphertext_is_a_crypto_error() {
        let sealed = box_seal(&payload(), PASS, KdfParams::TESTING).expect("seals");
        let mut bytes = B64.decode(&sealed.boxed).expect("b64");
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        let error = box_open(&sealed.kdf, &B64.encode(&bytes), PASS).expect_err("refuses");
        assert!(matches!(error, UnsealError::Crypto), "{error:?}");
    }

    #[test]
    fn an_empty_passphrase_is_refused() {
        let error = box_seal(&payload(), "", KdfParams::TESTING).expect_err("refuses");
        assert!(matches!(error, SealError::EmptyPassphrase), "{error:?}");
    }

    #[test]
    fn an_unknown_kdf_is_refused() {
        let mut sealed = box_seal(&payload(), PASS, KdfParams::TESTING).expect("seals");
        sealed.kdf.name = "pbkdf2".to_string();
        let error = box_open(&sealed.kdf, &sealed.boxed, PASS).expect_err("refuses");
        assert!(matches!(error, UnsealError::Malformed(_)), "{error:?}");
    }

    #[test]
    fn two_seals_of_the_same_object_differ() {
        let first = box_seal(&payload(), PASS, KdfParams::TESTING).expect("seals");
        let second = box_seal(&payload(), PASS, KdfParams::TESTING).expect("seals");
        assert_ne!(first.kdf.salt, second.kdf.salt);
        assert_ne!(first.boxed, second.boxed);
    }

    #[test]
    fn the_default_cost_is_moderate() {
        assert_eq!(KdfParams::default(), KdfParams::MODERATE);
        assert_eq!(KdfParams::MODERATE.memlimit, 256 * 1024 * 1024);
    }
}
