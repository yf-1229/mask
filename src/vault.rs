//! Persistent encrypted vault: the mapping table, and on request the original
//! files, sealed under a passphrase only the human knows.
//!
//! The mapping table is the re-identification key, so it only ever leaves this
//! process as a sealed file ([`crate::sealed`]). The vault is that sealed file
//! with a long lifetime: it stays, so `mask <src> <dst>` can export a working
//! copy now and `mask restore` can still resolve its pseudonyms next week. What
//! that costs is stated in SECURITY.md — a copied vault is offline-attackable,
//! and the argon2id cost, the passphrase strength and [`DEFAULT_ATTEMPT_LIMIT`]
//! are what bound it.
//!
//! Layout:
//!
//! ```text
//! <vault>/
//! ├── table.maskbox          sealed {"v": 1, "records": [{token, value, ...}]}
//! ├── attempts.json          failed-passphrase counter (metadata, no secrets)
//! ├── lock                   advisory lock file (flock(2)); holds no data
//! └── originals/
//!     ├── index.json         [{"path", "file", "bytes"}] (names only)
//!     └── <slug>.maskbox     sealed {"v": 1, "path", "data": "<base64>"}
//! ```
//!
//! Fail-closed properties:
//! - every command that opens the vault for writing or for export/restore holds
//!   the exclusive advisory lock ([`Vault::lock`]) across its whole
//!   read-modify-write; a second run refuses with [`VaultError::Busy`] after a
//!   bounded wait instead of interleaving, so two runs can neither rebind a
//!   token to the other run's value nor silently drop each other's bindings
//! - a wrong passphrase increments the counter; at the limit the vault refuses
//!   every open until a human removes `attempts.json` by hand (the CLI offers
//!   no reset command, so an agent cannot script one)
//! - that counter is one budget for the whole vault: a guess aimed at any
//!   sealed file in it — the table or a sealed original — spends the same
//!   count, so a second sealed file can neither reset nor extend it
//! - a tampered blob fails authentication (XSalsa20-Poly1305), never half-opens
//! - `create` refuses to overwrite an existing vault, so a mistyped setup can
//!   never silently discard the only copy of the mapping table
//! - [`Vault::save`] opens the stored table with the candidate passphrase
//!   before sealing over it: sealing is not authentication, and a typo must
//!   never re-key the only copy of the mapping

use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::sealed::{box_open, box_seal, now_unix, KdfParams, SealedBox};

pub const VAULT_VERSION: u32 = 1;

/// How long an unlocked vault stays usable inside one process.
///
/// A CLI run is one command, so "unlocked" is a property of the process, not of
/// a session: the window exists so the passphrase sits in a deadline-bound,
/// zeroizing holder instead of an ordinary local for as long as the command
/// runs, and so a long-lived holder (an embedder, a future GUI that wraps this
/// CLI) has a deadline to inherit. When it closes, the held passphrase is
/// zeroized and the next operation refuses with [`VaultError::Relocked`]; the
/// CLI answers that with one more prompt, which is also what makes the window
/// safe to keep short. Nothing is left on disk to expire.
pub const DEFAULT_UNLOCK_TTL_SECONDS: u64 = 60;

/// Failed passphrases tolerated before the vault locks itself shut. High
/// enough for a human's typos, low enough that online guessing is pointless.
pub const DEFAULT_ATTEMPT_LIMIT: u32 = 10;

/// Largest sealed file the vault will read. The table is kilobytes; a sealed
/// original is a whole file, so this is generous — the point is that the bound
/// exists before the read, not that it is tight.
pub const MAX_VAULT_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// How long a command waits for another process's vault lock before refusing.
///
/// An export over a large tree can take a while, so the wait is not zero — but
/// it is bounded: a command never queues behind another process indefinitely.
/// When the wait runs out the command refuses with [`VaultError::Busy`] and
/// says so, which is the fail-closed direction: two interleaved runs are worse
/// than one refused one.
pub const DEFAULT_LOCK_WAIT: Duration = Duration::from_secs(10);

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
    WrongPassphrase {
        remaining: u32,
    },
    Locked {
        limit: u32,
        attempts_file: PathBuf,
    },
    /// The short unlock window closed; the passphrase has to be typed again.
    Relocked {
        ttl_seconds: u64,
    },
    Io(String),
    Crypto(String),
    /// The failed-attempt counter could not be written, so the attempt budget
    /// cannot be enforced — fail closed rather than hand out free guesses.
    CounterUnwritable {
        attempts_file: PathBuf,
        reason: String,
    },
    /// Another process holds the vault's advisory lock. The command refused
    /// rather than interleave its read-modify-write with that process — the
    /// exact failure this lock exists to prevent (two exports rebinding one
    /// token to different values, or the later save silently dropping the
    /// earlier run's bindings).
    Busy {
        lock_file: PathBuf,
        waited: Duration,
    },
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
            VaultError::CounterUnwritable {
                attempts_file,
                reason,
            } => write!(
                f,
                "cannot record the failed attempt in {} ({reason}) — refusing to \
                 open until the counter can be written",
                attempts_file.display()
            ),
            VaultError::Relocked { ttl_seconds } => write!(
                f,
                "the vault relocked after {ttl_seconds}s — type the passphrase again"
            ),
            VaultError::Busy { lock_file, waited } => write!(
                f,
                "the vault is busy: another mask process holds the lock at {} — waited {} \
                 and refusing rather than interleave two runs (nothing was read or written; \
                 retry when the other command finishes)",
                lock_file.display(),
                format_wait(*waited)
            ),
        }
    }
}

/// How a bounded lock wait reads in an error message.
fn format_wait(waited: Duration) -> String {
    if waited.as_secs() > 0 {
        format!("{}s", waited.as_secs())
    } else {
        format!("{}ms", waited.as_millis())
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
    unlock_ttl: Duration,
    unlocked: Arc<Mutex<Option<Unlocked>>>,
}

/// The vault's exclusive advisory lock, held for the whole of one command.
///
/// Acquired with [`Vault::lock`] or [`Vault::lock_waiting`] and released when
/// the guard is dropped. On unix the lock is flock(2) on the lock file inside
/// the vault directory, so it dies with the process — a command that panics or
/// is killed cannot leave the vault locked. On targets without flock(2) the
/// equivalent is an exclusively-created lock file removed on drop; a hard kill
/// can leave that file behind, and the [`VaultError::Busy`] message then tells
/// the human to remove it by hand — the same deliberate-reset posture as
/// `attempts.json`.
///
/// The lock is advisory: it coordinates the mask processes that all take it.
/// Every command that opens the vault for writing or for export/restore must
/// hold it from before the first read of the table until after the last write
/// — in `src/cli.rs` that is `cmd_export` (open → bind → merge → save),
/// `cmd_restore` and `cmd_setup_vault`. While it is held, the read-modify-write
/// of both `table.maskbox` and `attempts.json` is serialized against every
/// other mask process, so two runs can neither rebind a token to another run's
/// value nor silently drop each other's bindings. A command that cannot take
/// the lock within its bounded wait refuses with [`VaultError::Busy`]; it
/// never runs without the lock and never queues indefinitely.
#[must_use = "the lock is released when the guard is dropped; a guard dropped at once locks nothing"]
#[derive(Debug)]
pub struct VaultLock {
    path: PathBuf,
    file: std::fs::File,
}

impl VaultLock {
    /// The lock file inside the vault directory. It holds no data; on unix it
    /// is deliberately left in place when the lock is released (unlinking a
    /// flock'd file would let a third process create a fresh inode and take a
    /// second lock while another process still holds the first).
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        platform::release(&self.path, &self.file);
    }
}

/// The passphrase held for the unlock window, and when that window closes.
///
/// `Debug` prints nothing of it: a stray `{:?}` on a [`Vault`] must not be able
/// to put a passphrase into a log.
struct Unlocked {
    passphrase: Zeroizing<String>,
    not_after: Instant,
}

impl fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Unlocked { .. }")
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VaultFile {
    v: u32,
    #[serde(flatten)]
    sealed: SealedBox,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Attempts {
    /// The sealed file that failed last. Metadata only: the count below is
    /// deliberately *not* keyed by it, because one budget covers the whole
    /// vault. Keying the budget by file let a guess aimed at a sealed original
    /// hand the table's ten attempts back (a second copy of the mapping is
    /// enough, and `setup --vault --import` writes one).
    #[serde(default)]
    table: String,
    #[serde(default)]
    count: u32,
    #[serde(default)]
    limit: u32,
}

impl Vault {
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Vault {
            dir: dir.into(),
            params: KdfParams::MODERATE,
            unlock_ttl: Duration::from_secs(DEFAULT_UNLOCK_TTL_SECONDS),
            unlocked: Arc::new(Mutex::new(None)),
        }
    }

    /// Where a vault lives when nobody says otherwise:
    /// `$XDG_CONFIG_HOME/mask/vault` (mode 600, outside any checkout).
    pub fn default_dir() -> PathBuf {
        crate::config::user_config_dir().join("vault")
    }

    /// A different unlock window. Tests use a short one; an embedder that knows
    /// how long its own command takes can raise it, but the default is the
    /// posture and a longer window is a deliberate choice.
    pub fn with_unlock_ttl(mut self, ttl: Duration) -> Self {
        self.unlock_ttl = ttl;
        self
    }

    /// Cheap parameters for tests only. Never use in production.
    #[cfg(test)]
    fn testing(dir: impl Into<PathBuf>) -> Self {
        Vault {
            dir: dir.into(),
            params: KdfParams::TESTING,
            unlock_ttl: Duration::from_secs(DEFAULT_UNLOCK_TTL_SECONDS),
            unlocked: Arc::new(Mutex::new(None)),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Hold the passphrase for the unlock window.
    ///
    /// This does not save key derivations — every seal and open has its own
    /// salt, so each one runs argon2id anyway. What it buys is a secret with a
    /// deadline: the command does not carry a plain `String` passphrase around
    /// for its whole life, and a holder that outlives the command relocks.
    pub fn unlock(&self, passphrase: &str) -> Result<(), VaultError> {
        if passphrase.is_empty() {
            return Err(VaultError::EmptyPassphrase);
        }
        self.hold(Zeroizing::new(passphrase.to_string()));
        Ok(())
    }

    /// Drop the held passphrase now. A command calls this when it is done, so
    /// the window closes with the work rather than with the process.
    pub fn relock(&self) {
        *self.guard() = None;
    }

    fn hold(&self, passphrase: Zeroizing<String>) {
        let not_after = Instant::now() + self.unlock_ttl;
        *self.guard() = Some(Unlocked {
            passphrase,
            not_after,
        });
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, Option<Unlocked>> {
        // A panic elsewhere must not turn into "cannot open the vault": the
        // value behind this lock is a passphrase, not an invariant.
        self.unlocked
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The passphrase for one operation: the one supplied, or the one held
    /// while the window is open. Expired means relocked — never "try anyway".
    fn resolve(&self, supplied: Option<&str>) -> Result<Zeroizing<String>, VaultError> {
        if let Some(passphrase) = supplied {
            if passphrase.is_empty() {
                return Err(VaultError::EmptyPassphrase);
            }
            let held = Zeroizing::new(passphrase.to_string());
            self.hold(held.clone());
            return Ok(held);
        }
        let mut guard = self.guard();
        let current = match guard.as_ref() {
            Some(unlocked) if Instant::now() < unlocked.not_after => {
                Some(unlocked.passphrase.clone())
            }
            _ => None,
        };
        if current.is_none() {
            *guard = None;
        }
        current.ok_or(VaultError::Relocked {
            ttl_seconds: self.unlock_ttl.as_secs(),
        })
    }

    fn table_path(&self) -> PathBuf {
        self.dir.join("table.maskbox")
    }

    fn lock_path(&self) -> PathBuf {
        self.dir.join("lock")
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

    /// Take the vault's exclusive advisory lock with the default bounded wait
    /// ([`DEFAULT_LOCK_WAIT`]). See [`VaultLock`] for the contract every
    /// vault-writing or export/restore command must keep: hold the returned
    /// guard across the whole read-modify-write, not around single calls.
    pub fn lock(&self) -> Result<VaultLock, VaultError> {
        self.lock_waiting(DEFAULT_LOCK_WAIT)
    }

    /// Take the lock, waiting at most `wait` for the current holder to finish,
    /// then refusing with [`VaultError::Busy`]. `Duration::ZERO` tries once and
    /// refuses immediately if the lock is held.
    ///
    /// Fails closed on every error: a lock file that cannot be created or
    /// locked is a refusal, never a run without the lock.
    pub fn lock_waiting(&self, wait: Duration) -> Result<VaultLock, VaultError> {
        let path = self.lock_path();
        // The lock file lives inside the vault directory, so the directory
        // must exist first — including for `setup --vault`, which takes the
        // lock before `create` has written anything.
        ensure_private_dir(&self.dir)?;
        let deadline = Instant::now() + wait;
        loop {
            match platform::try_acquire(&path) {
                Ok(Some(file)) => return Ok(VaultLock { path, file }),
                Ok(None) => {}
                Err(error) => return Err(io(&path, error)),
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(VaultError::Busy {
                    lock_file: path,
                    waited: wait,
                });
            }
            std::thread::sleep(Duration::from_millis(50).min(deadline - now));
        }
    }

    /// Create an empty vault. Refuses when one exists: the mapping table is
    /// the re-identification key, and a second `setup` must never discard it.
    pub fn create(&self, passphrase: Option<&str>) -> Result<(), VaultError> {
        if self.exists() {
            return Err(VaultError::Exists(self.dir.clone()));
        }
        let passphrase = self.resolve(passphrase)?;
        self.seal_table(&passphrase, &VaultTable::default())?;
        let _ = std::fs::remove_file(self.attempts_path());
        Ok(())
    }

    /// Open the mapping table, enforcing the failed-attempt lockout.
    ///
    /// `None` means "the passphrase held by the unlock window"; a closed window
    /// is [`VaultError::Relocked`], never an open vault.
    pub fn open(&self, passphrase: Option<&str>) -> Result<VaultTable, VaultError> {
        let passphrase = self.resolve(passphrase)?;
        let value = self.open_payload(&self.table_path(), passphrase.as_str())?;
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
    ///
    /// The candidate passphrase is verified against the stored table first.
    /// Sealing is not authentication — `box_seal` will seal under any string —
    /// so a successful seal used to be taken as proof of the key, and a typo at
    /// the CLI's single re-prompt silently re-keyed the vault: the true
    /// passphrase stopped opening it and every working copy whose tokens lived
    /// only in that table was no longer restorable. The last decision before
    /// the rename is now an *open*, so a wrong passphrase returns
    /// [`VaultError::WrongPassphrase`] (and spends one attempt) without the
    /// stored file being touched at all.
    pub fn save(&self, passphrase: Option<&str>, table: &VaultTable) -> Result<(), VaultError> {
        let passphrase = self.resolve(passphrase)?;
        if self.exists() {
            // Also the lockout check: a locked vault refuses a save, exactly as
            // it refuses an open.
            self.open_payload(&self.table_path(), passphrase.as_str())?;
        }
        self.seal_table(&passphrase, table)?;
        // The counter was earned back by the successful open above, not by the
        // seal: a seal that proves nothing must not clear a failed attempt.
        let _ = std::fs::remove_file(self.attempts_path());
        Ok(())
    }

    fn seal_table(&self, passphrase: &str, table: &VaultTable) -> Result<(), VaultError> {
        let payload = json!({
            "v": VAULT_VERSION,
            "updated_at": now_unix(),
            "records": table.records,
        });
        self.seal_into(&self.table_path(), &payload, passphrase)
    }

    /// Seal `src` into the vault. Names are kept (metadata), contents are not:
    /// the point is that the plaintext can leave the working tree without the
    /// information leaving the machine. The plaintext is never deleted here —
    /// removing it is the human's call.
    pub fn import_originals(
        &self,
        passphrase: Option<&str>,
        src: &Path,
    ) -> Result<Vec<OriginalEntry>, VaultError> {
        let passphrase = self.resolve(passphrase)?;
        let passphrase = passphrase.as_str();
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
    pub fn open_original(
        &self,
        passphrase: Option<&str>,
        path: &str,
    ) -> Result<Vec<u8>, VaultError> {
        let passphrase = self.resolve(passphrase)?;
        let passphrase = passphrase.as_str();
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
        // Bound the container before reading it: whoever wrote the file also
        // chose its length, and both the text and the decoded bytes are held in
        // memory at once.
        let size = std::fs::metadata(path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    VaultError::Missing(path.to_path_buf())
                } else {
                    io(path, e)
                }
            })?
            .len();
        if size > MAX_VAULT_FILE_BYTES {
            return Err(self.spend_refused(
                &format!("oversize:{size}"),
                crate::sealed::UnsealError::Malformed(format!(
                    "sealed file too large ({size} bytes, limit {MAX_VAULT_FILE_BYTES})"
                )),
            ));
        }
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
            Err(crate::sealed::UnsealError::Crypto) => Err(self.record_failure(&fingerprint)),
            // A container this build refuses to open on its own size, cost or
            // shape spends the same budget as a wrong passphrase: otherwise a
            // file that exhausts memory is a free, repeatable attempt.
            Err(error) => Err(self.spend_refused(&fingerprint, error)),
        }
    }

    /// Count one attempt for a container refused without opening it, keeping the
    /// reason visible unless the refusal was the attempt that locked the vault.
    fn spend_refused(&self, fingerprint: &str, error: crate::sealed::UnsealError) -> VaultError {
        match self.record_failure(fingerprint) {
            locked @ VaultError::Locked { .. } => locked,
            _ => VaultError::Crypto(error.to_string()),
        }
    }

    fn check_lockout(&self, _fingerprint: &str) -> Result<(), VaultError> {
        let Some(attempts) = self.read_attempts() else {
            return Ok(());
        };
        let limit = if attempts.limit == 0 {
            DEFAULT_ATTEMPT_LIMIT
        } else {
            attempts.limit
        };
        // One budget for the vault, whatever sealed file the guess was aimed
        // at: the answer is the same either way, so the refusal is also not an
        // oracle for "this is not the file behind the counter".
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
            .filter(|attempts| attempts.limit > 0)
            .map_or(DEFAULT_ATTEMPT_LIMIT, |attempts| attempts.limit);
        // Counted across the whole vault and never reset by a different file:
        // guessing at a sealed original spends the table's budget too, so the
        // bound is on the passphrase, not on one of its uses.
        let count = previous.as_ref().map_or(0, |attempts| attempts.count) + 1;
        let attempts = Attempts {
            table: fingerprint.to_string(),
            count,
            limit,
        };
        // A counter that cannot be persisted is not a counter: report the
        // failure instead of counting nothing and handing out another guess.
        if let Err(error) = serde_json::to_vec(&attempts)
            .map_err(|e| VaultError::Crypto(e.to_string()))
            .and_then(|text| write_private(&self.attempts_path(), &text))
        {
            return VaultError::CounterUnwritable {
                attempts_file: self.attempts_path(),
                reason: error.to_string(),
            };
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

/// Identity of a sealed file — recorded in the counter file so a human can see
/// which one failed last. The *count* is not keyed by it: one budget covers the
/// whole vault (see [`Attempts`]).
fn fingerprint(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The vault directory itself: owner-only, created on demand. Every write and
/// every lock acquisition goes through this, so the mode is proven rather than
/// assumed.
fn ensure_private_dir(dir: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        // The directory holds sealed files, the counter and the lock: nothing
        // in it is for other accounts, and it is what the random leaf name
        // relies on.
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir).map_err(|e| io(dir, e))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| io(dir, e))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
    Ok(())
}

#[cfg(unix)]
mod platform {
    //! The platform half of the advisory lock: flock(2), declared directly
    //! against the C library every unix target already links — the crate adds
    //! no dependency for one system call, and the single-binary promise is
    //! untouched. The operation constants are the POSIX/BSD values, identical
    //! on Linux and macOS.

    use std::os::unix::io::{AsRawFd, RawFd};
    use std::path::Path;

    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const LOCK_UN: i32 = 8;

    extern "C" {
        fn flock(fd: RawFd, operation: i32) -> i32;
    }

    /// Open the lock file and try to take the exclusive lock without
    /// blocking. `Ok(None)` means another process holds it.
    pub fn try_acquire(path: &Path) -> Result<Option<std::fs::File>, std::io::Error> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            // The lock file holds no data and is never written; truncating it
            // would be pointless, and another process may hold the lock on
            // this very inode.
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        // SAFETY: `file` holds a valid, open descriptor for the length of the
        // call, and flock(2) with LOCK_EX|LOCK_NB either takes the lock on this
        // open file description or fails with EWOULDBLOCK. Locks are per open
        // file description, so a second mask process — or a second handle in
        // this one — conflicts with a holder exactly as intended.
        let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
        if rc == 0 {
            return Ok(Some(file));
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            Ok(None)
        } else {
            Err(error)
        }
    }

    /// Release the lock. Closing the descriptor right after would release it
    /// anyway; the explicit unlock keeps the intent visible. The lock file
    /// itself is deliberately left in place — see [`crate::vault::VaultLock`].
    pub fn release(_path: &Path, file: &std::fs::File) {
        // SAFETY: same argument as in `try_acquire`; LOCK_UN on a descriptor
        // this process holds is valid, and a failure here is not actionable
        // because closing the descriptor releases the lock regardless.
        unsafe {
            flock(file.as_raw_fd(), LOCK_UN);
        }
    }
}

/// The platform half of the advisory lock, where there is no flock(2) to
/// declare: an exclusively-created lock file. Creation is atomic, so at most
/// one process holds the lock; the file is removed when the guard drops. A
/// hard kill can leave it behind — the [`crate::vault::VaultError::Busy`]
/// message tells the human to remove it by hand, the same deliberate-reset
/// posture as `attempts.json`.
#[cfg(not(unix))]
mod platform {
    use std::path::Path;

    pub fn try_acquire(path: &Path) -> Result<Option<std::fs::File>, std::io::Error> {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(file) => Ok(Some(file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub fn release(path: &Path, _file: &std::fs::File) {
        let _ = std::fs::remove_file(path);
    }
}

/// Atomic, private write: the vault holds the re-identification key, so the
/// file must never be readable by anyone else, and a crash must not leave a
/// half-written table.
///
/// A predictable sibling name plus `File::create` would let anything that can
/// write in the vault directory pre-occupy the temp path (a symlink to a file
/// the operator owns) and read the plaintext, or leave a 0644 window between
/// the write and a later chmod. So: parent created 0700, a random leaf created
/// exclusively with the mode on the handle, the mode proven after the write, the
/// temp removed on every error path.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let name = path.file_name().map_or_else(
        || "vault".to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    let mut collided = 0u32;
    let (tmp, mut file) = loop {
        let candidate = parent.join(format!(".{name}.{}.tmp", crate::replace::random_hex(8)));
        let mut options = std::fs::OpenOptions::new();
        // Exclusive creation: an existing entry at that name is never opened or
        // followed, so there is no temp path to pre-occupy.
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && collided < 16 => {
                collided += 1;
            }
            Err(error) => return Err(io(&candidate, error)),
        }
    };
    let written = (|| -> Result<(), VaultError> {
        file.write_all(bytes).map_err(|e| io(&tmp, e))?;
        file.sync_all().map_err(|e| io(&tmp, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // fchmod on this very handle, then prove it: the file is never
            // reachable under a wider mode, not even for the length of a write.
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| io(&tmp, e))?;
            let actual = file
                .metadata()
                .map_err(|e| io(&tmp, e))?
                .permissions()
                .mode()
                & 0o777;
            if actual != 0o600 {
                return Err(io(
                    &tmp,
                    std::io::Error::other(format!(
                        "refusing to commit a vault file with mode {actual:o}"
                    )),
                ));
            }
        }
        Ok(())
    })();
    drop(file);
    if let Err(error) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(io(path, error));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    #[test]
    fn a_vault_write_is_private_and_leaves_no_temp_behind() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mask-vault-modes-{NEXT:?}"));
        let _ = std::fs::remove_dir_all(&dir);
        let nested = dir.join("originals");
        let path = nested.join("index.json");

        write_private(&path, b"{}").expect("writes");

        let dir_mode = std::fs::metadata(&nested)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "the vault directory is owner-only");
        let file_mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "a sealed file is owner-only");
        let leftovers: Vec<_> = std::fs::read_dir(&nested)
            .expect("read")
            .map(|entry| entry.expect("entry").file_name())
            .filter(|name| name != "index.json")
            .collect();
        assert!(leftovers.is_empty(), "no temp file left: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_vault_temp_name_is_never_written_through() {
        use std::os::unix::fs::symlink;

        // The temp path used to be `path.with_extension("tmp")`, so anything
        // that could write in the vault directory could plant a symlink there
        // and receive the plaintext table.
        let dir = std::env::temp_dir().join(format!("mask-vault-planted-{NEXT:?}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "untouched").expect("write");
        symlink(&victim, dir.join("attempts.tmp")).expect("symlink");

        write_private(&dir.join("attempts.json"), b"{\"count\":1}").expect("writes");

        assert_eq!(
            std::fs::read_to_string(&victim).expect("read"),
            "untouched",
            "the planted name must not be opened"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("attempts.json")).expect("read"),
            "{\"count\":1}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_oversize_sealed_file_is_refused_and_spends_an_attempt() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");
        let table = vault.dir().join("table.maskbox");
        // Sparse: the size is what the check reads, and no bytes are allocated.
        let file = std::fs::File::create(&table).expect("create");
        file.set_len(MAX_VAULT_FILE_BYTES + 1).expect("set_len");
        drop(file);

        let error = vault.open(Some("right")).expect_err("refused");
        assert!(format!("{error}").contains("too large"), "{error}");
        assert!(
            vault.attempts_path().exists(),
            "a refused container spends the same budget as a wrong passphrase"
        );
    }

    #[test]
    fn a_malformed_container_spends_an_attempt() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");
        // Well-formed JSON, unknown KDF: the refusal comes from `box_open`, so
        // it must be counted rather than retried for free.
        let text = serde_json::json!({
            "v": VAULT_VERSION,
            "kdf": {"name": "not-argon2", "salt": "AAAA", "opslimit": 1, "memlimit": 16384},
            "boxed": "AAAA",
        });
        std::fs::write(
            vault.dir().join("table.maskbox"),
            serde_json::to_string(&text).expect("json"),
        )
        .expect("write");

        let error = vault.open(Some("right")).expect_err("refused");
        assert!(format!("{error}").contains("unsupported kdf"), "{error}");
        let attempts = vault.read_attempts().expect("counter written");
        assert_eq!(attempts.count, 1);
    }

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
        vault
            .create(Some("correct horse battery"))
            .expect("creates");
        let table = VaultTable {
            records: vec![record("⟦人名1⟧", "山田太郎")],
        };
        vault
            .save(Some("correct horse battery"), &table)
            .expect("saves");
        let opened = vault.open(Some("correct horse battery")).expect("opens");
        assert_eq!(opened, table);

        // The sealed file must not contain the raw value anywhere.
        let raw = std::fs::read_to_string(vault.table_path()).expect("table file");
        assert!(!raw.contains("山田太郎"), "{raw}");
        assert!(raw.contains("\"kdf\""), "{raw}");
    }

    #[test]
    fn refuses_to_overwrite_an_existing_vault() {
        let vault = temp_vault();
        vault.create(Some("passphrase one")).expect("creates");
        match vault.create(Some("passphrase two")) {
            Err(VaultError::Exists(_)) => {}
            other => panic!("expected Exists, got {other:?}"),
        }
        // The first passphrase still opens it: setup never discarded the table.
        vault
            .open(Some("passphrase one"))
            .expect("original passphrase");
    }

    #[test]
    fn counts_failed_attempts_and_locks_after_the_limit() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");

        for expected in (1..DEFAULT_ATTEMPT_LIMIT).rev() {
            match vault.open(Some("wrong")) {
                Err(VaultError::WrongPassphrase { remaining }) => {
                    assert_eq!(remaining, expected)
                }
                other => panic!("expected WrongPassphrase, got {other:?}"),
            }
        }
        match vault.open(Some("wrong")) {
            Err(VaultError::Locked { limit, .. }) => assert_eq!(limit, DEFAULT_ATTEMPT_LIMIT),
            other => panic!("expected Locked on the last attempt, got {other:?}"),
        }
        // Locked is sticky: even the right passphrase is refused until the
        // counter file is removed by hand.
        match vault.open(Some("right")) {
            Err(VaultError::Locked { .. }) => {}
            other => panic!("expected Locked, got {other:?}"),
        }
        std::fs::remove_file(vault.attempts_path()).expect("reset by hand");
        vault
            .open(Some("right"))
            .expect("opens after the human reset");
    }

    /// Sealing is not authentication: a save under a passphrase that does not
    /// open the stored table must fail, spend an attempt, and leave the only
    /// copy of the mapping under the passphrase it already had.
    #[test]
    fn a_wrong_passphrase_never_re_keys_the_table() {
        let vault = temp_vault();
        vault.create(Some("the real passphrase")).expect("creates");
        let saved = VaultTable {
            records: vec![record("⟦人名1⟧", "山田太郎")],
        };
        vault
            .save(Some("the real passphrase"), &saved)
            .expect("saves");
        let before = std::fs::read(vault.table_path()).expect("table file");

        let merged = VaultTable {
            records: vec![record("⟦人名1⟧", "山田太郎"), record("⟦人名2⟧", "鈴木一郎")],
        };
        match vault.save(Some("the real passphras"), &merged) {
            Err(VaultError::WrongPassphrase { remaining }) => {
                assert_eq!(remaining, DEFAULT_ATTEMPT_LIMIT - 1)
            }
            other => panic!("expected WrongPassphrase, got {other:?}"),
        }
        // Nothing was written: the byte-for-byte table is the one that was there.
        assert_eq!(
            std::fs::read(vault.table_path()).expect("table file"),
            before,
            "a failed save must not touch the stored table"
        );
        // The real passphrase still opens the table, and the typo does not.
        let opened = vault.open(Some("the real passphrase")).expect("opens");
        assert_eq!(opened, saved);
        assert!(matches!(
            vault.open(Some("the real passphras")),
            Err(VaultError::WrongPassphrase { .. })
        ));
    }

    /// The counter is earned back only by a save that verified.
    #[test]
    fn a_failed_save_does_not_clear_the_counter() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");
        assert!(matches!(
            vault.open(Some("wrong")),
            Err(VaultError::WrongPassphrase { remaining: 9 })
        ));
        assert!(matches!(
            vault.save(Some("wrong"), &VaultTable::default()),
            Err(VaultError::WrongPassphrase { remaining: 8 })
        ));
        // The budget kept counting: nine more and the vault is locked, not reset.
        for _ in 0..8 {
            let _ = vault.save(Some("wrong"), &VaultTable::default());
        }
        assert!(matches!(
            vault.open(Some("right")),
            Err(VaultError::Locked { .. })
        ));
    }

    #[test]
    fn a_successful_save_clears_the_counter() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");
        assert!(vault.open(Some("wrong")).is_err());
        vault
            .save(Some("right"), &VaultTable::default())
            .expect("save proves the passphrase");
        vault.open(Some("right")).expect("counter cleared");
    }

    /// One budget for the whole vault: a wrong guess aimed at a sealed original
    /// must not hand the table's attempts back. Keyed by file it did — a second
    /// sealed file (which `setup --vault --import` writes) was enough to reset
    /// the count to zero on every alternating guess.
    #[test]
    fn a_guess_at_another_sealed_file_spends_the_same_budget() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");
        let src = std::env::temp_dir().join(format!(
            "mask-vault-guess-src-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&src);
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("list.txt"), "山田太郎").unwrap();
        vault
            .import_originals(Some("right"), &src)
            .expect("imports an original");

        // Nine wrong guesses against the table: one attempt left.
        for expected in (1..DEFAULT_ATTEMPT_LIMIT).rev() {
            match vault.open(Some("wrong")) {
                Err(VaultError::WrongPassphrase { remaining }) => {
                    assert_eq!(remaining, expected)
                }
                other => panic!("expected WrongPassphrase, got {other:?}"),
            }
        }
        // The wrong guess against the sealed original spends the same budget, so
        // it must not answer "nine attempts left" again.
        match vault.open_original(Some("wrong"), "list.txt") {
            Err(VaultError::Locked { .. }) => {}
            other => {
                panic!("a guess at another sealed file must spend the same budget, got {other:?}")
            }
        }
        // …and the tenth guess against the table is Locked, not a fresh budget.
        match vault.open(Some("wrong")) {
            Err(VaultError::Locked { .. }) => {}
            other => panic!("expected Locked, got {other:?}"),
        }
        // Sticky, as documented: the right passphrase waits for a human to
        // remove attempts.json.
        assert!(matches!(
            vault.open(Some("right")),
            Err(VaultError::Locked { .. })
        ));
        std::fs::remove_file(vault.attempts_path()).expect("reset by hand");
        vault
            .open(Some("right"))
            .expect("opens after the human reset");
    }

    #[test]
    fn refuses_a_tampered_table() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");
        let path = vault.table_path();
        let mut file: VaultFile =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let mut boxed = B64.decode(&file.sealed.boxed).unwrap();
        let last = boxed.len() - 1;
        boxed[last] ^= 0x01;
        file.sealed.boxed = B64.encode(&boxed);
        std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        match vault.open(Some("right")) {
            Err(VaultError::WrongPassphrase { .. }) | Err(VaultError::Locked { .. }) => {}
            other => panic!("tampered table must fail authentication, got {other:?}"),
        }
    }

    #[test]
    fn seals_originals_and_opens_them_by_name() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");
        let src = std::env::temp_dir().join(format!(
            "mask-vault-src-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&src);
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("list.txt"), "山田太郎 090-1234-5678").unwrap();
        std::fs::write(src.join("sub/data.bin"), [0u8, 1, 2, 3]).unwrap();

        let imported = vault
            .import_originals(Some("right"), &src)
            .expect("imports");
        assert_eq!(imported.len(), 2);

        let text = vault
            .open_original(Some("right"), "list.txt")
            .expect("opens");
        assert_eq!(String::from_utf8(text).unwrap(), "山田太郎 090-1234-5678");
        let binary = vault
            .open_original(Some("right"), "sub/data.bin")
            .expect("opens");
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
        match vault.open(Some("anything")) {
            Err(VaultError::Missing(_)) => {}
            other => panic!("expected Missing, got {other:?}"),
        }
    }

    #[test]
    fn the_unlock_window_closes_and_the_vault_relocks() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");

        // A deliberately short window on the same directory. Creating a vault
        // writes and fsyncs files, and that must not race the window this test
        // is about, so the window gets its own handle.
        let short =
            Vault::testing(vault.dir().to_path_buf()).with_unlock_ttl(Duration::from_millis(120));
        short.unlock("right").expect("unlocks");
        assert!(short.resolve(None).is_ok(), "the window is open");

        std::thread::sleep(Duration::from_millis(200));
        assert!(
            matches!(short.resolve(None), Err(VaultError::Relocked { .. })),
            "the window closes on its own, with no call to relock"
        );

        // Relocked is not locked: the passphrase opens a new window, and a
        // whole operation runs through it.
        let generous =
            Vault::testing(vault.dir().to_path_buf()).with_unlock_ttl(Duration::from_secs(30));
        generous.unlock("right").expect("unlocks again");
        assert!(generous.resolve(None).is_ok(), "a new window is open");
        generous.open(None).expect("opens through the window");
    }

    #[test]
    fn relock_closes_the_window_immediately() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");
        vault.relock();
        match vault.open(None) {
            Err(VaultError::Relocked { .. }) => {}
            other => panic!("expected Relocked after an explicit relock, got {other:?}"),
        }
    }

    #[test]
    fn an_empty_passphrase_never_opens_a_window() {
        let vault = temp_vault();
        assert!(matches!(vault.unlock(""), Err(VaultError::EmptyPassphrase)));
        match vault.open(None) {
            Err(VaultError::Relocked { .. }) => {}
            other => panic!("expected Relocked, got {other:?}"),
        }
    }

    /// The regression test for the concurrent-exports finding lives in
    /// tests/vault_cli.rs; these pin the lock's own contract.
    #[test]
    fn the_lock_is_exclusive_and_the_refusal_is_bounded_and_clear() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");
        let held = vault
            .lock_waiting(Duration::ZERO)
            .expect("first takes the lock");

        // A second handle on the same directory — another process, as far as
        // flock is concerned: locks are per open file description.
        let other = Vault::testing(vault.dir().to_path_buf());
        let started = Instant::now();
        match other.lock_waiting(Duration::from_millis(200)) {
            Err(VaultError::Busy { lock_file, waited }) => {
                assert_eq!(lock_file, vault.dir().join("lock"));
                assert_eq!(waited, Duration::from_millis(200));
                let message = format!("{}", VaultError::Busy { lock_file, waited });
                assert!(message.contains("busy"), "{message}");
                assert!(message.contains("another mask process"), "{message}");
            }
            other => panic!("expected Busy while the lock is held, got {other:?}"),
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(200),
            "it waited the bounded time: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "and never queues indefinitely: {elapsed:?}"
        );

        drop(held);
        let _reacquired = other
            .lock_waiting(Duration::ZERO)
            .expect("dropping the guard releases the lock");
    }

    #[test]
    fn the_lock_file_lives_in_the_vault_directory_and_holds_no_data() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");
        let lock = vault.lock().expect("takes the lock");
        assert_eq!(lock.path(), vault.dir().join("lock"));
        let lock_path = lock.path().to_path_buf();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = std::fs::metadata(lock.path()).expect("stat");
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600, "owner-only");
            assert_eq!(metadata.len(), 0, "the lock file holds no data");
        }
        drop(lock);
        #[cfg(unix)]
        assert!(
            lock_path.exists(),
            "on unix the file stays; only the flock is released"
        );
        #[cfg(not(unix))]
        assert!(
            !lock_path.exists(),
            "on the create-new fallback the file is removed on drop"
        );
        let _reacquired = vault
            .lock_waiting(Duration::ZERO)
            .expect("the lock can be taken again");
    }

    #[test]
    fn the_lock_can_be_taken_before_the_vault_exists() {
        // `mask setup --vault` takes the lock before `create`, so the directory
        // does not exist yet — and must come into being owner-only.
        let vault = temp_vault();
        assert!(!vault.dir().exists());
        let lock = vault
            .lock_waiting(Duration::ZERO)
            .expect("lock on a fresh directory");
        assert!(vault.dir().is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(vault.dir())
                .expect("stat")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "the vault directory is owner-only");
        }
        drop(lock);
        vault
            .create(Some("right"))
            .expect("creates once the lock is released");
    }

    /// The lock covers the attempts.json read-modify-write too: concurrent
    /// opens that each fail once must count every failure, not lose increments
    /// to a race between the counter's read and write.
    #[test]
    fn the_lock_serializes_the_failed_attempt_counter() {
        let vault = temp_vault();
        vault.create(Some("right")).expect("creates");
        let threads: Vec<_> = (0..4)
            .map(|_| {
                let vault = Vault::testing(vault.dir().to_path_buf());
                std::thread::spawn(move || {
                    let _lock = vault
                        .lock_waiting(Duration::from_secs(10))
                        .expect("takes the lock");
                    assert!(matches!(
                        vault.open(Some("wrong")),
                        Err(VaultError::WrongPassphrase { .. })
                    ));
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("joins");
        }
        let attempts = vault.read_attempts().expect("counter written");
        assert_eq!(attempts.count, 4, "no increment was lost");
    }
}
