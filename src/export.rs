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

use crate::session::Session;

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
    /// Model directory for the `ocr` feature (`gateway.ocr_models`).
    pub ocr_models: Option<&'a Path>,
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

    let mut report = ExportReport::default();
    let mut images = image_support(options.ocr_models);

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
                    write_private(&dst.join(&rel_path), masked.as_bytes())?;
                    report.masked.push(label);
                }
                Err(_) => match images.extract(&label, &bytes, session)? {
                    #[cfg(feature = "ocr")]
                    ImageOutcome::Text(masked) => {
                        // Pixels are never copied: the masked text is the only
                        // artifact, next to where the image was.
                        let target = dst.join(format!("{label}.txt"));
                        write_private(&target, masked.as_bytes())?;
                        report.masked.push(format!("{label}.txt"));
                        report.excluded.push(ExcludedFile {
                            path: label,
                            reason: "image (pixels dropped; masked text written alongside)"
                                .to_string(),
                        });
                    }
                    ImageOutcome::NotAnImage(reason) => {
                        if options.copy_unknown {
                            write_private(&dst.join(&rel_path), &bytes)?;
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

/// Why a binary file was not turned into text.
enum ImageOutcome {
    /// OCR read the image and the session masked its words.
    #[cfg(feature = "ocr")]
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
    #[cfg(feature = "ocr")]
    engine: Option<crate::images::pp_ocr::PpOcrEngine>,
}

fn image_support(_models: Option<&Path>) -> ImageSupport {
    #[cfg(feature = "ocr")]
    {
        let engine = crate::images::pp_ocr::resolve_model_dir(_models)
            .and_then(|dir| crate::images::pp_ocr::PpOcrEngine::load(&dir).ok());
        ImageSupport { engine }
    }
    #[cfg(not(feature = "ocr"))]
    {
        ImageSupport {}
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
        #[cfg(feature = "ocr")]
        {
            use crate::images::OcrEngine;
            let Some(engine) = self.engine.as_ref() else {
                return Ok(ImageOutcome::NotAnImage(
                    "image (the ocr feature is built in, but its model directory was not found; \
                     pixels are never copied)"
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
        #[cfg(not(feature = "ocr"))]
        {
            let _ = (bytes, session);
            Ok(ImageOutcome::NotAnImage(
                "image (this build cannot read it; enable the `ocr` feature; pixels are never copied)"
                    .to_string(),
            ))
        }
    }
}

#[cfg(feature = "ocr")]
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
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create {}", parent.display()))?;
    }
    let tmp = path.with_extension("masktmp");
    {
        let mut file = std::fs::File::create(&tmp)
            .with_context(|| format!("cannot write {}", tmp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("cannot write {}", tmp.display()))?;
        file.sync_all()
            .with_context(|| format!("cannot write {}", tmp.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot set permissions on {}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(())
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
