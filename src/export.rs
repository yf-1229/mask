//! `mask <src> <dst>`: a masked working copy of a directory tree.
//!
//! This is the boundary the vault workflow is built on: the directory an LLM
//! or an agent is pointed at holds pseudonyms only, and the raw values stay in
//! the original tree (and, on request, sealed in the vault).
//!
//! Fail-closed rules, one per file type:
//!
//! | file | what happens |
//! |---|---|
//! | UTF-8 text | masked and written |
//! | image | text extracted and masked when the `ocr` feature and its models are present (pixels never copied); otherwise excluded and counted |
//! | anything else (not UTF-8) | excluded and counted; `--copy-unknown` is the recorded human override |
//! | symlink | never followed, excluded and counted |
//! | the source tree | never modified |
//!
//! Reports carry counts, relative paths and line numbers only — never a value.
//! `--strict` turns "a likely miss was found" into exit 1, the same contract
//! `mask audit` has.

use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};

use crate::replace::ImportStatus;
use crate::session::Session;
use crate::vault::{VaultRecord, VaultTable};

/// What a run may do beyond the fail-closed defaults.
#[derive(Default)]
pub struct ExportOptions<'a> {
    /// Copy files whose type this build cannot vouch for. A human's explicit,
    /// recorded choice (`--copy-unknown`); the report lists every one.
    pub copy_unknown: bool,
    /// Write into a non-empty destination. Without it, merging into an
    /// existing tree is refused: a half-masked mixed tree is the one output
    /// that looks complete and is not.
    pub force: bool,
    /// Model directory for the `ocr` feature (`[mask] ocr_models`).
    pub ocr_models: Option<&'a Path>,
    /// An OCR engine to use instead of resolving the model directory. `None`
    /// (the CLI's choice) means the real PP-OCRv4 engine when this build has
    /// the `ocr` feature; tests inject a fake so the policy is exercised in the
    /// default build too.
    pub ocr_engine: Option<std::sync::Arc<dyn crate::images::OcrEngine>>,
}

#[derive(Debug, Default)]
pub struct ExportReport {
    /// Relative paths masked and written.
    pub masked: Vec<String>,
    /// Relative paths left out, with the reason.
    pub excluded: Vec<ExcludedFile>,
    /// Relative paths copied verbatim under `--copy-unknown`.
    pub copied_unknown: Vec<String>,
    /// Likely detection misses, by relative path and line.
    pub suspicions: Vec<SuspicionLine>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedFile {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspicionLine {
    pub path: String,
    pub line: usize,
    pub label: &'static str,
}

impl ExportReport {
    pub fn is_clean(&self) -> bool {
        self.suspicions.is_empty()
    }
}

/// Mask `src` into `dst`. Creates `dst`; never touches `src`.
pub fn export_tree(
    session: &mut Session,
    src: &Path,
    dst: &Path,
    options: &ExportOptions<'_>,
) -> Result<ExportReport> {
    if !src.is_dir() {
        bail!("{} is not a directory", src.display());
    }
    let src_canon = src
        .canonicalize()
        .with_context(|| format!("cannot resolve {}", src.display()))?;
    validate_destination(&src_canon, dst, options.force)?;
    // Create and resolve the destination root exactly once. Everything written
    // below it is then walked one component at a time, because
    // `validate_destination` can only vouch for the root: with `--force` into a
    // tree another principal can write, a symlinked subdirectory would otherwise
    // carry the export's files outside the destination.
    std::fs::create_dir_all(dst).with_context(|| format!("cannot create {}", dst.display()))?;
    let dst_root = dst
        .canonicalize()
        .with_context(|| format!("cannot resolve {}", dst.display()))?;

    let mut report = ExportReport::default();
    let mut images = image_support(options.ocr_models, options.ocr_engine.clone());

    let mut stack: Vec<(PathBuf, PathBuf)> = vec![(src_canon.clone(), PathBuf::new())];
    while let Some((dir, rel)) = stack.pop() {
        let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(&dir)
            .with_context(|| format!("cannot read {}", dir.display()))?
            .collect::<std::io::Result<Vec<_>>>()
            .with_context(|| format!("cannot read {}", dir.display()))?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let rel_path = rel.join(entry.file_name());
            let label = rel_path.to_string_lossy().replace('\\', "/");
            let file_type = entry
                .file_type()
                .with_context(|| format!("cannot stat {}", entry.path().display()))?;
            if file_type.is_symlink() {
                report.excluded.push(ExcludedFile {
                    path: label,
                    reason: "symlink (never followed)".to_string(),
                });
                continue;
            }
            if file_type.is_dir() {
                stack.push((entry.path(), rel_path));
                continue;
            }
            if !file_type.is_file() {
                report.excluded.push(ExcludedFile {
                    path: label,
                    reason: "not a regular file".to_string(),
                });
                continue;
            }
            let bytes = std::fs::read(entry.path())
                .with_context(|| format!("cannot read {}", entry.path().display()))?;
            match std::str::from_utf8(&bytes) {
                Ok(text) => {
                    let text = text.to_string();
                    let (masked, _detected, suspicions) = session
                        .masked_conservatively(&text)
                        .map_err(|full| anyhow::anyhow!("{full}"))?;
                    // Not misses any more: the working copy carries a pseudonym
                    // where the value was. They stay in the report so a human
                    // registers the term instead of trusting the net.
                    for suspicion in suspicions {
                        report.suspicions.push(SuspicionLine {
                            path: label.clone(),
                            line: suspicion.line,
                            label: suspicion.kind.label(),
                        });
                    }
                    refuse_if_leaked(session, &label, &masked)?;
                    refuse_if_name_leaked(session, &rel_path)?;
                    write_private(&dst_root, &rel_path, masked.as_bytes())?;
                    report.masked.push(label);
                }
                Err(_) => match images.extract(&label, &bytes, session)? {
                    ImageOutcome::Text(masked) => {
                        // Pixels are never copied: the masked text is the only
                        // artifact, next to where the image was.
                        let target = PathBuf::from(format!("{label}.txt"));
                        refuse_if_leaked(session, &target.to_string_lossy(), &masked)?;
                        refuse_if_name_leaked(session, &target)?;
                        write_private(&dst_root, &target, masked.as_bytes())?;
                        report.masked.push(format!("{label}.txt"));
                        report.excluded.push(ExcludedFile {
                            path: label,
                            reason: "image (pixels dropped; masked text written alongside)"
                                .to_string(),
                        });
                    }
                    ImageOutcome::NotAnImage(reason) => {
                        if options.copy_unknown {
                            refuse_if_name_leaked(session, &rel_path)?;
                            write_private(&dst_root, &rel_path, &bytes)?;
                            report.copied_unknown.push(label);
                        } else {
                            report.excluded.push(ExcludedFile {
                                path: label,
                                reason: format!("{reason}; --copy-unknown copies it verbatim"),
                            });
                        }
                    }
                },
            }
        }
    }
    Ok(report)
}

/// The output gate, applied where the bytes are about to be written.
///
/// A value the session detected must not survive into the working copy: the
/// tree an agent or an LLM is pointed at is the one artefact whose whole
/// promise is that it carries pseudonyms. A hit stops the export rather than
/// skipping the file, because a working copy with a hole in it reads as
/// complete to whoever opens it, and the vault is not updated either — there is
/// nothing restorable behind a tree that failed this check.
fn refuse_if_leaked(session: &Session, output: &str, masked: &str) -> Result<()> {
    let hits = crate::gate::scan(output, masked, &session.pseudonyms.raw_values());
    if hits.is_empty() {
        return Ok(());
    }
    bail!(
        "output gate: a detected value survived masking — nothing further was written.\n{}\n\
         the export stopped at {output}: the destination tree is incomplete and the vault was \
         not updated, so do not use or share it",
        crate::gate::render(&hits, false)
    )
}

/// The output gate over the *names* this export creates below the destination
/// root. A working copy whose file name still carries a real value leaks it just
/// as plainly as its contents would, and `山田太郎_notes.md` is the ordinary case:
/// a name copied from the source tree, not a directory the operator chose.
fn refuse_if_name_leaked(session: &Session, rel_path: &Path) -> Result<()> {
    let names: Vec<String> = rel_path
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    let hits = crate::gate::scan_names(&names, &session.pseudonyms.raw_values());
    if hits.is_empty() {
        return Ok(());
    }
    bail!(
        "output gate: a detected value is part of a file name this export was about to \
         create — nothing further was written.\n{}\n\
         the export stopped there: the destination tree is incomplete and the vault was not \
         updated, so do not use or share it",
        crate::gate::render(&hits, false)
    )
}

/// A pseudonym token the vault already binds to one value while the session
/// bound it to another. Carries the token only — never a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenClash {
    pub token: String,
}

impl std::fmt::Display for TokenClash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the token {} is already bound to a different value in the vault, so a working copy \
             carrying it would not restore to its own value",
            self.token
        )
    }
}

impl std::error::Error for TokenClash {}

/// Allocate this export's ids against the vault, before a single file is masked.
///
/// The id pool is a per-session shuffle, so a fresh export can draw an id the
/// vault already owns; the working copy would then carry that token for a
/// different person, and the merge into the vault keeps the older value while
/// `mask restore` rebuilds its map from the vault. The result is the one failure
/// this workflow exists to prevent: a restore that emits another person's real
/// value, with exit 0 and no unresolved token to warn anyone.
///
/// Importing every stored binding first removes each bound id from the pool (and
/// keeps a value's token stable across exports, which is what makes the working
/// copies mutually consistent). A vault that has bound as many entities as the
/// session has room for now fails the export with
/// [`crate::replace::SessionFull`] instead of reusing an id — strictness over
/// availability, because the available alternative is a copy that restores
/// wrong.
///
/// [`TokenClash`] means the stored table itself binds one token to two values (a
/// corrupted or hand-edited vault). No merge rule can restore such a table, so
/// the export refuses instead of writing a copy on top of it.
pub fn bind_against_vault(session: &mut Session, table: &VaultTable) -> Result<(), TokenClash> {
    for record in &table.records {
        match session
            .pseudonyms
            .import_record(&record.token, &record.value, record.occurrences)
        {
            ImportStatus::Imported | ImportStatus::Already => {}
            ImportStatus::Conflict => {
                return Err(TokenClash {
                    token: record.token.clone(),
                })
            }
            // A token this build cannot parse never occupied an id in the pool,
            // so it cannot collide. The record stays untouched in the vault and
            // `mask restore` counts it as an unusable record.
            ImportStatus::Invalid => {}
        }
    }
    Ok(())
}

/// Merge a finished export's bindings into the vault table; returns how many are
/// new.
///
/// A token the table already binds to a different value is [`TokenClash`] and
/// fatal for the export — never "keep the older value": the working copy on disk
/// was written minutes ago with the new meaning, so preferring the old value is
/// exactly what makes a later restore substitute the wrong person. With
/// [`bind_against_vault`] run first this cannot happen; this is the check that
/// keeps it that way.
///
/// The session must have been seeded from `table` ([`bind_against_vault`]): for
/// an imported binding the session's occurrence count already contains the
/// imported base, so it replaces the table's count instead of being added to it.
pub fn merge_into_vault(table: &mut VaultTable, session: &Session) -> Result<usize, TokenClash> {
    let mut added = 0usize;
    for record in session.pseudonyms.export_records() {
        match table
            .records
            .iter_mut()
            .find(|existing| existing.token == record.token)
        {
            Some(existing) if existing.value == record.value => {
                existing.occurrences = record.occurrences;
            }
            Some(_) => {
                return Err(TokenClash {
                    token: record.token,
                })
            }
            None => {
                table.records.push(VaultRecord {
                    token: record.token,
                    value: record.value,
                    occurrences: record.occurrences,
                });
                added += 1;
            }
        }
    }
    Ok(added)
}

/// Why a binary file was not turned into text.
enum ImageOutcome {
    /// OCR read the image and the session masked its words.
    Text(String),
    /// Not an image this build can read; the reason is for the report.
    NotAnImage(String),
}

fn is_image_name(label: &str) -> bool {
    let lower = label.to_ascii_lowercase();
    [
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

struct ImageSupport {
    engine: Option<std::sync::Arc<dyn crate::images::OcrEngine>>,
}

/// Resolve the OCR engine: an injected one (tests), else the real PP-OCRv4
/// engine when this build has the feature and the model files are present.
/// Absent means every image is excluded — pixels are never copied either way.
fn image_support(
    models: Option<&Path>,
    injected: Option<std::sync::Arc<dyn crate::images::OcrEngine>>,
) -> ImageSupport {
    if injected.is_some() {
        return ImageSupport { engine: injected };
    }
    #[cfg(feature = "ocr")]
    {
        let engine = crate::images::pp_ocr::resolve_model_dir(models)
            .and_then(|dir| crate::images::pp_ocr::PpOcrEngine::load(&dir).ok())
            .map(|engine| {
                std::sync::Arc::new(engine) as std::sync::Arc<dyn crate::images::OcrEngine>
            });
        ImageSupport { engine }
    }
    #[cfg(not(feature = "ocr"))]
    {
        let _ = models;
        ImageSupport { engine: None }
    }
}

impl ImageSupport {
    fn extract(
        &mut self,
        label: &str,
        bytes: &[u8],
        session: &mut Session,
    ) -> Result<ImageOutcome> {
        if !is_image_name(label) {
            return Ok(ImageOutcome::NotAnImage(
                "binary (not UTF-8 text; its type cannot be vouched for)".to_string(),
            ));
        }
        let Some(engine) = self.engine.as_ref() else {
            return Ok(ImageOutcome::NotAnImage(
                "image (no OCR engine for this build or its model files are missing; pixels are \
                 never copied)"
                    .to_string(),
            ));
        };
        let media_type = media_type_for(label);
        let lines = match engine.read_text(bytes, media_type) {
            Ok(lines) => lines,
            Err(_) => {
                return Ok(ImageOutcome::NotAnImage(
                    "image (OCR could not read it; pixels are never copied)".to_string(),
                ))
            }
        };
        if lines.iter().all(|line| line.trim().is_empty()) {
            return Ok(ImageOutcome::NotAnImage(
                "image (OCR found no text; pixels are never copied)".to_string(),
            ));
        }
        let text = lines.join("\n");
        let (masked, _detected, _suspicions) = session
            .masked_conservatively(&text)
            .map_err(|full| anyhow::anyhow!("{full}"))?;
        Ok(ImageOutcome::Text(masked))
    }
}

fn media_type_for(label: &str) -> &'static str {
    let lower = label.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".bmp") {
        "image/bmp"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".tif") || lower.ends_with(".tiff") {
        "image/tiff"
    } else {
        "image/jpeg"
    }
}

/// The destination must be a new or empty directory, outside the source tree.
fn validate_destination(src_canon: &Path, dst: &Path, force: bool) -> Result<()> {
    if dst.as_os_str().is_empty() {
        bail!("destination must not be empty");
    }
    let dst_abs = if dst.is_absolute() {
        normalize_lexically(dst)
    } else {
        normalize_lexically(&std::env::current_dir()?.join(dst))
    };
    // Compare like with like: the source was canonicalized, and canonicalize
    // also resolves symlinks (`/tmp` on macOS, `C:\Users\RUNNER~1` on Windows)
    // and yields a `\\?\` verbatim path on Windows. A plain absolute path never
    // matches that, which would let a destination inside the source through.
    let dst_resolved = resolve_existing_prefix(&dst_abs);
    if dst_resolved.starts_with(src_canon) {
        bail!(
            "destination {} is inside the source tree (the working copy must be a separate tree)",
            dst_abs.display()
        );
    }
    if dst_resolved.exists() {
        if !dst_resolved.is_dir() {
            bail!("{} exists and is not a directory", dst_abs.display());
        }
        let empty = std::fs::read_dir(&dst_resolved)
            .with_context(|| format!("cannot read {}", dst_abs.display()))?
            .next()
            .is_none();
        if !empty && !force {
            bail!(
                "{} is not empty (refusing to merge into it — a half-masked mixed tree is \
                 the one output that looks complete and is not; pass --force to write into it)",
                dst_abs.display()
            );
        }
    }
    Ok(())
}

/// Resolve `.` and `..` without touching the filesystem (the destination may
/// not exist yet). Purely lexical, which is all the inside-the-source check
/// needs: both sides are absolute.
fn normalize_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Canonicalize the longest existing prefix of `path` and append the rest.
///
/// The destination usually does not exist yet, so it cannot be canonicalized
/// whole; but it has to be put through the same resolution as the source (which
/// `export_tree` canonicalizes) before the two can be compared, because
/// `canonicalize` resolves symlinks and, on Windows, returns a `\\?\` verbatim
/// path. A plain absolute path never matches a verbatim one.
fn resolve_existing_prefix(path: &Path) -> PathBuf {
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = path;
    loop {
        if let Ok(mut canonical) = cursor.canonicalize() {
            for part in missing.iter().rev() {
                canonical.push(part);
            }
            return canonical;
        }
        match (cursor.file_name(), cursor.parent()) {
            (Some(name), Some(parent)) => {
                missing.push(name.to_os_string());
                cursor = parent;
            }
            // Nothing on this path exists (or it is a bare root): fall back to
            // the lexical form, which is all the source check can then use.
            _ => return path.to_path_buf(),
        }
    }
}

/// Atomic, mode-600 write into the working copy.
///
/// Everything below the destination root is checked with `lstat` first: a
/// symlinked subdirectory (or a symlink sitting on the file's own name) is
/// refused rather than followed, so `--force` into a directory another
/// principal can write can never create or replace a file outside the
/// destination. Symlinks are never followed on the source side either; the same
/// rule is owed to the destination. `--force` authorises a merge into a
/// non-empty tree and nothing more.
///
/// The check is per component with `lstat` (no `openat`/`O_NOFOLLOW` here, to
/// stay on std), so a principal that can swap a directory for a symlink between
/// the check and the open still wins that race; the window is one `create` wide
/// and the content is pseudonyms only, which is why the stricter fix (a
/// descriptor-relative walk) is not owed by this path.
///
/// The temp file is created exclusively under a random name for the same reason
/// `restore -o` does it: a pre-planted entry must not be reused as the carrier
/// of the rename.
fn write_private(dst_root: &Path, rel_path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let path = dst_root.join(rel_path);
    if let Some(parent) = path.parent() {
        create_dir_all_below_root(dst_root, parent)?;
    }
    refuse_symlink(&path)?;
    let mut collided = 0u32;
    let (tmp, mut file) = loop {
        let candidate = parent_or_dot(&path).join(format!(
            ".{}.{}.masktmp",
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
            crate::replace::random_hex(8)
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && collided < 16 => {
                collided += 1;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot write {}", candidate.display()))
            }
        }
    };
    let written = (|| -> Result<()> {
        file.write_all(bytes)
            .with_context(|| format!("cannot write {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot write {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Set on the handle, and re-read: the working copy holds pseudonyms,
            // but it is written next to an operator's own tree and mode 600 is
            // the stated contract.
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("cannot set permissions on {}", tmp.display()))?;
            let actual = file.metadata()?.permissions().mode() & 0o777;
            if actual != 0o600 {
                anyhow::bail!("refusing to commit a file with mode {actual:o} instead of 600");
            }
        }
        Ok(())
    })();
    drop(file);
    if let Err(error) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(error).with_context(|| format!("cannot write {}", path.display()));
    }
    if let Err(error) = std::fs::rename(&tmp, &path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error).with_context(|| format!("cannot write {}", path.display()));
    }
    Ok(())
}

fn parent_or_dot(path: &Path) -> PathBuf {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

/// `create_dir_all` that refuses to walk through anything that is not a real
/// directory below `root`.
fn create_dir_all_below_root(root: &Path, dir: &Path) -> Result<()> {
    let rel = dir.strip_prefix(root).unwrap_or(dir);
    let mut current = if dir.starts_with(root) {
        root.to_path_buf()
    } else {
        PathBuf::new()
    };
    for component in rel.components() {
        match component {
            Component::CurDir => continue,
            Component::ParentDir => {
                // `rel` comes from a directory entry name, so this cannot occur;
                // if it ever does, the path left the destination.
                bail!("refusing to write through {}", dir.display());
            }
            other => current.push(other),
        }
        match std::fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => bail!(
                "refusing to write through the symlink {} — symlinks below the destination are \
                 never followed (nothing was written outside {})",
                current.display(),
                root.display()
            ),
            Ok(meta) if !meta.is_dir() => bail!(
                "{} exists and is not a directory (refusing to merge the export there)",
                current.display()
            ),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::create_dir(&current)
                    .with_context(|| format!("cannot create {}", current.display()))?;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot stat {}", current.display()))
            }
        }
    }
    Ok(())
}

/// Refuse an existing symlink on the path we are about to replace.
fn refuse_symlink(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => bail!(
            "refusing to write {} — it is a symlink and symlinks below the destination are never \
             followed",
            path.display()
        ),
        Ok(meta) if !meta.is_file() => bail!(
            "{} exists and is not a regular file (refusing to replace it)",
            path.display()
        ),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("cannot stat {}", path.display())),
    }
}

/// Group suspicions by path for the CLI report.
pub fn group_suspicions(suspicions: &[SuspicionLine]) -> Vec<(String, Vec<usize>)> {
    let mut grouped: Vec<(String, Vec<usize>)> = Vec::new();
    for hint in suspicions {
        match grouped.iter_mut().find(|(path, _)| *path == hint.path) {
            Some((_, lines)) => lines.push(hint.line),
            None => grouped.push((hint.path.clone(), vec![hint.line])),
        }
    }
    grouped
}
