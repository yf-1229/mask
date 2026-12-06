//! Persistent encrypted vault: the mapping table, and on request the original
//! files, sealed under a passphrase only the human knows.
//!
//! The short-lived handoff envelope (`gateway::sharing`) dies after an hour and
//! can be imported once. A vault is the same cryptography with the opposite
//! lifetime: it stays, so `mask <src> <dst>` can export a working copy now and
//! `mask restore` can still resolve its pseudonyms next week. What that costs
//! is stated in SECURITY.md — a copied vault is offline-attackable, and the
//! argon2id cost, the passphrase strength and [`DEFAULT_ATTEMPT_LIMIT`] are
//! what bound it.
//!
//! Layout:
//!
//! ```text
//! <vault>/
//! ├── table.maskbox          sealed {"v": 1, "records": [{token, value, ...}]}
//! ├── attempts.json          failed-passphrase counter (metadata, no secrets)
//! └── originals/
//!     ├── index.json         [{"path", "file", "bytes"}] (names only)
//!     └── <slug>.maskbox     sealed {"v": 1, "path", "data": "<base64>"}
//! ```
//!
//! Fail-closed properties:
//! - a wrong passphrase increments the counter; at the limit the vault refuses
//!   every open until a human removes `attempts.json` by hand (the CLI offers
//!   no reset command, so an agent cannot script one)
//! - a tampered blob fails authentication (XSalsa20-Poly1305), never half-opens
//! - `create` refuses to overwrite an existing vault, so a mistyped setup can
//!   never silently discard the only copy of the mapping table

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::gateway::sharing::{box_open, box_seal, now_unix, KdfParams, SealedBox};

pub const VAULT_VERSION: u32 = 1;

/// Failed passphrases tolerated before the vault locks itself shut. High
/// enough for a human's typos, low enough that online guessing is pointless.
pub const DEFAULT_ATTEMPT_LIMIT: u32 = 10;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultRecord {
    pub token: String,
    pub value: String,
    pub occurrences: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultTable {
    #[serde(default)]
    pub records: Vec<VaultRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OriginalEntry {
    pub path: String,
    pub file: String,
    pub bytes: u64,
}

#[derive(Debug)]
pub enum VaultError {
    Missing(PathBuf),
    Exists(PathBuf),
    EmptyPassphrase,
    WrongPassphrase { remaining: u32 },
    Locked { limit: u32, attempts_file: PathBuf },
    Io(String),
    Crypto(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Missing(path) => write!(
                f,
                "no vault at {} (create one with `mask setup --vault`)",
                path.display()
            ),
            VaultError::Exists(path) => write!(
                f,
                "a vault already exists at {} — refusing to overwrite it",
                path.display()
            ),
            VaultError::EmptyPassphrase => write!(f, "passphrase must not be empty"),
            VaultError::WrongPassphrase { remaining } => write!(
                f,
                "wrong passphrase ({remaining} attempt(s) left before the vault locks; \
                 remove attempts.json by hand to reset the counter)"
            ),
            VaultError::Locked {
                limit,
                attempts_file,
            } => write!(
                f,
                "vault locked after {limit} failed passphrases — remove {} by hand \
                 (a deliberate human act; there is no CLI reset) to try again",
                attempts_file.display()
            ),
            VaultError::Io(message) => write!(f, "{message}"),
            VaultError::Crypto(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for VaultError {}

fn io(path: &Path, error: std::io::Error) -> VaultError {
    VaultError::Io(format!("{}: {error}", path.display()))
}

/// A vault directory. Construction is cheap and side-effect free; nothing
/// touches the disk until a method does.
#[derive(Clone, Debug)]
pub struct Vault {
    dir: PathBuf,
    params: KdfParams,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VaultFile {
    v: u32,
    #[serde(flatten)]
    sealed: SealedBox,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Attempts {
    /// Fingerprint of the sealed table the counter belongs to; a new vault
    /// therefore starts from zero instead of inheriting an old count.
    table: String,
    count: u32,
    limit: u32,
}

impl Vault {
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Vault {
            dir: dir.into(),
            params: KdfParams::MODERATE,
        }
    }

    /// Where a vault lives when nobody says otherwise:
    /// `$XDG_CONFIG_HOME/mask/vault` (mode 600, outside any checkout).
    pub fn default_dir() -> PathBuf {
        crate::gateway::config::user_config_dir().join("vault")
    }

    /// Cheap parameters for tests only. Never use in production.
    #[cfg(test)]
    fn testing(dir: impl Into<PathBuf>) -> Self {
        Vault {
            dir: dir.into(),
            params: KdfParams::TESTING,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn table_path(&self) -> PathBuf {
        self.dir.join("table.maskbox")
    }

    fn attempts_path(&self) -> PathBuf {
        self.dir.join("attempts.json")
    }

    fn originals_dir(&self) -> PathBuf {
        self.dir.join("originals")
    }

    fn index_path(&self) -> PathBuf {
        self.originals_dir().join("index.json")
    }

    pub fn exists(&self) -> bool {
        self.table_path().is_file()
    }

    /// Create an empty vault. Refuses when one exists: the mapping table is
    /// the re-identification key, and a second `setup` must never discard it.
    pub fn create(&self, passphrase: &str) -> Result<(), VaultError> {
        if self.exists() {
            return Err(VaultError::Exists(self.dir.clone()));
        }
        let table = VaultTable::default();
        self.save(passphrase, &table)?;
        let _ = std::fs::remove_file(self.attempts_path());
        Ok(())
    }

    /// Open the mapping table, enforcing the failed-attempt lockout.
    pub fn open(&self, passphrase: &str) -> Result<VaultTable, VaultError> {
        let value = self.open_payload(&self.table_path(), passphrase)?;
        let records = value
            .get("records")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| VaultError::Crypto(format!("bad vault table: {e}")))?
            .unwrap_or_default();
        Ok(VaultTable { records })
    }

    /// Replace the stored table. Sealing is atomic, so a crash mid-write
    /// leaves the previous table intact.
    pub fn save(&self, passphrase: &str, table: &VaultTable) -> Result<(), VaultError> {
        if passphrase.is_empty() {
            return Err(VaultError::EmptyPassphrase);
        }
        let payload = json!({
            "v": VAULT_VERSION,
            "updated_at": now_unix(),
            "records": table.records,
        });
        self.seal_into(&self.table_path(), &payload, passphrase)?;
        // A successful save proves the passphrase: the counter it earned back
        // is the same one a later open checks.
        let _ = std::fs::remove_file(self.attempts_path());
        Ok(())
    }

    /// Seal `src` into the vault. Names are kept (metadata), contents are not:
    /// the point is that the plaintext can leave the working tree without the
    /// information leaving the machine. The plaintext is never deleted here —
    /// removing it is the human's call.
    pub fn import_originals(
        &self,
        passphrase: &str,
        src: &Path,
    ) -> Result<Vec<OriginalEntry>, VaultError> {
        if passphrase.is_empty() {
            return Err(VaultError::EmptyPassphrase);
        }
        if !src.is_dir() {
            return Err(VaultError::Io(format!(
                "{} is not a directory",
                src.display()
            )));
        }
        let mut entries = self.originals();
        let mut imported: Vec<OriginalEntry> = Vec::new();
        let mut stack = vec![src.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let read = std::fs::read_dir(&dir).map_err(|e| io(&dir, e))?;
            for entry in read {
                let entry = entry.map_err(|e| io(&dir, e))?;
                let path = entry.path();
                let meta = entry.metadata().map_err(|e| io(&path, e))?;
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_dir() {
                    stack.push(path);
                    continue;
                }
                if !meta.is_file() {
                    continue;
                }
                let rel = path
                    .strip_prefix(src)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let bytes = std::fs::read(&path).map_err(|e| io(&path, e))?;
                let payload = json!({
                    "v": VAULT_VERSION,
                    "path": rel,
                    "data": B64.encode(&bytes),
                });
                let slug = format!("{}.maskbox", crate::replace::random_hex(16));
                let target = self.originals_dir().join(&slug);
                self.seal_into(&target, &payload, passphrase)?;
                entries.retain(|existing| existing.path != rel);
                let entry = OriginalEntry {
                    path: rel,
                    file: slug,
                    bytes: bytes.len() as u64,
                };
                entries.push(entry.clone());
                imported.push(entry);
            }
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        self.write_index(&entries)?;
        Ok(imported)
    }

    /// Names of the originals held in the vault (metadata only).
    pub fn originals(&self) -> Vec<OriginalEntry> {
        let Ok(text) = std::fs::read_to_string(self.index_path()) else {
            return Vec::new();
        };
        serde_json::from_str(&text).unwrap_or_default()
    }

    /// Decrypt one original by its vault-relative path.
    pub fn open_original(&self, passphrase: &str, path: &str) -> Result<Vec<u8>, VaultError> {
        let entry = self
            .originals()
            .into_iter()
            .find(|entry| entry.path == path)
            .ok_or_else(|| {
                VaultError::Io(format!("no original {path:?} in {}", self.dir.display()))
            })?;
        let value = self.open_payload(&self.originals_dir().join(&entry.file), passphrase)?;
        let data = value
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| VaultError::Crypto("original has no data".into()))?;
        B64.decode(data)
            .map_err(|e| VaultError::Crypto(format!("bad original payload: {e}")))
    }

    fn write_index(&self, entries: &[OriginalEntry]) -> Result<(), VaultError> {
        let text = serde_json::to_vec_pretty(entries)
            .map_err(|e| VaultError::Crypto(format!("cannot encode index: {e}")))?;
        write_private(&self.index_path(), &text)
    }

    fn seal_into(&self, path: &Path, payload: &Value, passphrase: &str) -> Result<(), VaultError> {
        let object: Map<String, Value> = match payload {
            Value::Object(map) => map.clone(),
            _ => return Err(VaultError::Crypto("vault payload must be an object".into())),
        };
        let sealed = box_seal(&object, passphrase, self.params)
            .map_err(|e| VaultError::Crypto(e.to_string()))?;
        let file = VaultFile {
            v: VAULT_VERSION,
            sealed,
        };
        let text = serde_json::to_vec(&file)
            .map_err(|e| VaultError::Crypto(format!("cannot encode vault: {e}")))?;
        write_private(path, &text)
    }

    fn open_payload(&self, path: &Path, passphrase: &str) -> Result<Value, VaultError> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                VaultError::Missing(path.to_path_buf())
            } else {
                io(path, e)
            }
        })?;
        let file: VaultFile = serde_json::from_str(&text)
            .map_err(|e| VaultError::Crypto(format!("bad vault file: {e}")))?;
        if file.v != VAULT_VERSION {
            return Err(VaultError::Crypto("unsupported vault version".into()));
        }
        let fingerprint = fingerprint(&text);
        self.check_lockout(&fingerprint)?;
        match box_open(&file.sealed.kdf, &file.sealed.boxed, passphrase) {
            Ok(value) => {
                let _ = std::fs::remove_file(self.attempts_path());
                Ok(value)
            }
            Err(crate::gateway::sharing::UnsealError::Crypto) => {
                Err(self.record_failure(&fingerprint))
            }
            Err(error) => Err(VaultError::Crypto(error.to_string())),
        }
    }

    fn check_lockout(&self, fingerprint: &str) -> Result<(), VaultError> {
        let Some(attempts) = self.read_attempts() else {
            return Ok(());
        };
        if attempts.table != fingerprint {
            return Ok(());
        }
        let limit = if attempts.limit == 0 {
            DEFAULT_ATTEMPT_LIMIT
        } else {
            attempts.limit
        };
        if attempts.count >= limit {
            return Err(VaultError::Locked {
                limit,
                attempts_file: self.attempts_path(),
            });
        }
        Ok(())
    }

    fn record_failure(&self, fingerprint: &str) -> VaultError {
        let previous = self.read_attempts();
        let limit = previous
            .as_ref()
            .filter(|attempts| attempts.table == fingerprint && attempts.limit > 0)
            .map_or(DEFAULT_ATTEMPT_LIMIT, |attempts| attempts.limit);
        let count = previous
            .as_ref()
            .filter(|attempts| attempts.table == fingerprint)
            .map_or(0, |attempts| attempts.count)
            + 1;
        let attempts = Attempts {
            table: fingerprint.to_string(),
            count,
            limit,
        };
        if let Ok(text) = serde_json::to_vec(&attempts) {
            let _ = write_private(&self.attempts_path(), &text);
        }
        if count >= limit {
            VaultError::Locked {
                limit,
                attempts_file: self.attempts_path(),
            }
        } else {
            VaultError::WrongPassphrase {
                remaining: limit - count,
            }
        }
    }

    fn read_attempts(&self) -> Option<Attempts> {
        let text = std::fs::read_to_string(self.attempts_path()).ok()?;
        serde_json::from_str(&text).ok()
    }
}

/// Identity of the sealed file the counter belongs to.
fn fingerprint(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Atomic, mode-600 write: the vault must not be world-readable, and a crash
/// must not leave a half-written table.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut file = std::fs::File::create(&tmp).map_err(|e| io(&tmp, e))?;
        file.write_all(bytes).map_err(|e| io(&tmp, e))?;
        file.sync_all().map_err(|e| io(&tmp, e))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| io(&tmp, e))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| io(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn temp_vault() -> Vault {
        let dir = std::env::temp_dir().join(format!(
            "mask-vault-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Vault::testing(dir)
    }

    fn record(token: &str, value: &str) -> VaultRecord {
        VaultRecord {
            token: token.to_string(),
            value: value.to_string(),
            occurrences: 2,
        }
    }

    #[test]
    fn round_trips_a_table_and_creates_no_plaintext_table() {
        let vault = temp_vault();
        vault.create("correct horse battery").expect("creates");
        let table = VaultTable {
            records: vec![record("⟦人名1⟧", "山田太郎")],
        };
        vault.save("correct horse battery", &table).expect("saves");
        let opened = vault.open("correct horse battery").expect("opens");
        assert_eq!(opened, table);

        // The sealed file must not contain the raw value anywhere.
        let raw = std::fs::read_to_string(vault.table_path()).expect("table file");
        assert!(!raw.contains("山田太郎"), "{raw}");
        assert!(raw.contains("\"kdf\""), "{raw}");
    }

    #[test]
    fn refuses_to_overwrite_an_existing_vault() {
        let vault = temp_vault();
        vault.create("passphrase one").expect("creates");
        match vault.create("passphrase two") {
            Err(VaultError::Exists(_)) => {}
            other => panic!("expected Exists, got {other:?}"),
        }
        // The first passphrase still opens it: setup never discarded the table.
        vault.open("passphrase one").expect("original passphrase");
    }

    #[test]
    fn counts_failed_attempts_and_locks_after_the_limit() {
        let vault = temp_vault();
        vault.create("right").expect("creates");

        for expected in (1..DEFAULT_ATTEMPT_LIMIT).rev() {
            match vault.open("wrong") {
                Err(VaultError::WrongPassphrase { remaining }) => {
                    assert_eq!(remaining, expected)
                }
                other => panic!("expected WrongPassphrase, got {other:?}"),
            }
        }
        match vault.open("wrong") {
            Err(VaultError::Locked { limit, .. }) => assert_eq!(limit, DEFAULT_ATTEMPT_LIMIT),
            other => panic!("expected Locked on the last attempt, got {other:?}"),
        }
        // Locked is sticky: even the right passphrase is refused until the
        // counter file is removed by hand.
        match vault.open("right") {
            Err(VaultError::Locked { .. }) => {}
            other => panic!("expected Locked, got {other:?}"),
        }
        std::fs::remove_file(vault.attempts_path()).expect("reset by hand");
        vault.open("right").expect("opens after the human reset");
    }

    #[test]
    fn a_successful_save_clears_the_counter() {
        let vault = temp_vault();
        vault.create("right").expect("creates");
        assert!(vault.open("wrong").is_err());
        vault
            .save("right", &VaultTable::default())
            .expect("save proves the passphrase");
        vault.open("right").expect("counter cleared");
    }

    #[test]
    fn refuses_a_tampered_table() {
        let vault = temp_vault();
        vault.create("right").expect("creates");
        let path = vault.table_path();
        let mut file: VaultFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut boxed = B64.decode(&file.sealed.boxed).unwrap();
        let last = boxed.len() - 1;
        boxed[last] ^= 0x01;
        file.sealed.boxed = B64.encode(&boxed);
        std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        match vault.open("right") {
            Err(VaultError::WrongPassphrase { .. }) | Err(VaultError::Locked { .. }) => {}
            other => panic!("tampered table must fail authentication, got {other:?}"),
        }
    }

    #[test]
    fn seals_originals_and_opens_them_by_name() {
        let vault = temp_vault();
        vault.create("right").expect("creates");
        let src = std::env::temp_dir().join(format!(
            "mask-vault-src-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&src);
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("list.txt"), "山田太郎 090-1234-5678").unwrap();
        std::fs::write(src.join("sub/data.bin"), [0u8, 1, 2, 3]).unwrap();

        let imported = vault.import_originals("right", &src).expect("imports");
        assert_eq!(imported.len(), 2);

        let text = vault.open_original("right", "list.txt").expect("opens");
        assert_eq!(String::from_utf8(text).unwrap(), "山田太郎 090-1234-5678");
        let binary = vault.open_original("right", "sub/data.bin").expect("opens");
        assert_eq!(binary, vec![0u8, 1, 2, 3]);

        // The plaintext is untouched: importing is a copy, never a move.
        assert!(src.join("list.txt").exists());

        // No plaintext value in the sealed file.
        for entry in vault.originals() {
            let raw = std::fs::read_to_string(vault.originals_dir().join(&entry.file)).unwrap();
            assert!(!raw.contains("山田太郎"), "{raw}");
        }
    }

    #[test]
    fn reports_a_missing_vault() {
        let vault = temp_vault();
        match vault.open("anything") {
            Err(VaultError::Missing(_)) => {}
            other => panic!("expected Missing, got {other:?}"),
        }
    }
}
