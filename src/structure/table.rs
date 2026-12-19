//! The structure type table: which labels exist, and how coarse they are.
//!
//! Design: `docs/superpowers/specs/2026-12-13-structure-all-noun-mask-design.md`
//! (section 「型表（プロジェクト単位の変更・追加）」).
//!
//! Two operations, and only two:
//!
//! - **add** a label the structurer may use (`疾患`, `検査`, `薬剤` — a hospital's
//!   words). The token then reads `⟦疾患k3m9x2ab⟧` instead of `⟦その他名詞…⟧`.
//! - **coarsen** a built-in label to `その他名詞` (`疾病` collapses), which
//!   removes the *existence* of the category from the output. Coarsening can
//!   only move toward less disclosure, never toward more.
//!
//! Why the table is data and not an enum: masking does not depend on the label
//! — every maskable noun is masked in this mode. The label only decides what
//! the token *says*, so a per-project list is enough, and a typo in it can
//! never unmask anything.
//!
//! Fail-closed rules:
//!
//! - `その他名詞` is the fallback: it cannot be removed, renamed or coarsened,
//!   and an unknown or unparseable label lands on it.
//! - A label is validated when the table is built (NFKC, no whitespace or
//!   control characters, no bracket or quote characters, length cap, unique
//!   after normalization). The labels are passed to the local structurer as a
//!   closed list inside a prompt, so a label is also an injection surface.
//! - A project-local file may only **add** and **coarsen**. Redefining what the
//!   operator's own config defined is a load error, never a silent override:
//!   the working directory is where an agent writes (see `crate::config`).

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use unicode_normalization::UnicodeNormalization;

/// The built-in labels, in report order. `その他名詞` is the fallback and is
/// always last.
pub const BUILT_IN: &[&str] = &["人名", "組織", "場所", "数", "その他名詞"];

/// The fallback label: everything unrecognized lands here.
pub const FALLBACK: &str = "その他名詞";

/// Longest accepted label. Longer is refused rather than truncated: a label
/// that had to be cut is a label the operator did not write.
const MAX_LABEL_CHARS: usize = 16;

/// Which labels exist and how coarse they are.
#[derive(Clone, Debug)]
pub struct TypeTable {
    /// Display labels the structurer may use, built-ins first.
    labels: Vec<String>,
    /// Built-in labels collapsed to [`FALLBACK`].
    coarsened: BTreeSet<String>,
}

impl Default for TypeTable {
    fn default() -> Self {
        Self::built_in()
    }
}

impl TypeTable {
    /// The built-in table: 人名 / 組織 / 場所 / 数 / その他名詞.
    pub fn built_in() -> Self {
        TypeTable {
            labels: BUILT_IN.iter().map(|label| label.to_string()).collect(),
            coarsened: BTreeSet::new(),
        }
    }

    /// The built-in table plus the operator's `[structure]` lists.
    pub fn from_config(types: &[String], coarsen: &[String]) -> Result<Self> {
        let mut table = TypeTable::built_in();
        table.apply(types, coarsen, Origin::Config)?;
        Ok(table)
    }

    /// Apply a project-local `mask.types.toml`: add and coarsen only.
    pub fn merge_project(&mut self, project: ProjectTypes) -> Result<()> {
        self.apply(&project.types, &project.coarsen, Origin::Project)
    }

    fn apply(&mut self, types: &[String], coarsen: &[String], origin: Origin) -> Result<()> {
        for label in coarsen {
            let label = validate_label(label)?;
            if label == FALLBACK {
                bail!("{FALLBACK} is the fallback label: it cannot be coarsened");
            }
            if !BUILT_IN.contains(&label.as_str()) {
                bail!(
                    "cannot coarsen {label:?}: only the built-in labels ({}) can be coarsened",
                    BUILT_IN.join(" / ")
                );
            }
            if origin == Origin::Project && !self.labels.iter().any(|l| l == &label) {
                // Unreachable for a built-in, kept explicit for clarity.
                bail!("cannot coarsen {label:?}: it is not in the table");
            }
            self.coarsened.insert(label);
        }
        for label in types {
            let label = validate_label(label)?;
            if BUILT_IN.contains(&label.as_str()) {
                bail!(
                    "cannot redefine {label:?}: the built-in labels ({}) are fixed. Use \
                     `coarsen` to collapse one, or pick a new name",
                    BUILT_IN.join(" / ")
                );
            }
            if self.labels.iter().any(|existing| existing == &label) {
                match origin {
                    Origin::Config => bail!("structure type {label:?} is listed twice"),
                    Origin::Project => bail!(
                        "the project file may only add labels or coarsen built-in ones; \
                         {label:?} is already defined by the operator's config"
                    ),
                }
            }
            self.labels.push(label);
        }
        Ok(())
    }

    /// The label a token actually shows.
    ///
    /// Coarsening and the unknown case both land on [`FALLBACK`], so a model
    /// that invents a label can never widen what the output discloses.
    pub fn display<'a>(&'a self, label: &'a str) -> &'a str {
        if label == FALLBACK || self.coarsened.contains(label) {
            return FALLBACK;
        }
        if self.labels.iter().any(|known| known == label) {
            label
        } else {
            FALLBACK
        }
    }

    /// The closed list handed to the structurer, coarsened labels removed (a
    /// category the output must not name is not offered as a choice either).
    pub fn prompt_labels(&self) -> Vec<&str> {
        self.labels
            .iter()
            .map(String::as_str)
            .filter(|label| *label != FALLBACK && !self.coarsened.contains(*label))
            .collect()
    }

    /// Every label the table knows, for tests and reports.
    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    pub fn is_coarsened(&self, label: &str) -> bool {
        self.coarsened.contains(label)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Config,
    Project,
}

/// A project-local `mask.types.toml`.
///
/// ```toml
/// types = ["疾患", "検査", "薬剤"]
/// coarsen = ["疾病"]
/// ```
///
/// Read from the working directory by `mask structure` only. The rules are the
/// [`TypeTable`] ones: adding and coarsening, nothing else.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectTypes {
    #[serde(default)]
    pub types: Vec<String>,
    #[serde(default)]
    pub coarsen: Vec<String>,
}

impl ProjectTypes {
    /// The most a project type file may hold: a label list, not a document.
    const MAX_PROJECT_FILE_BYTES: u64 = 64 * 1024;

    /// Read the file when it exists. A file that exists but does not parse is
    /// an error: silently ignoring it would run with a smaller table than the
    /// operator wrote.
    ///
    /// The read is bounded and does not follow symlinks (the run-4 finding
    /// structure-project-types-read-unbounded-follows-symlinks): the working
    /// directory is where an untrusted checkout or an agent writes, and a
    /// project file that was a symlink to /dev/zero used to hang the command
    /// with no bound and ~1 GB/s of memory growth. A path that is not a small
    /// regular file is a load error, reported without echoing any content.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        // lstat, not stat: a symlink is refused, never followed.
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("cannot stat {}", path.display()))
            }
        };
        if !metadata.file_type().is_file() {
            bail!(
                "{} is not a regular file — a project type file must be one; symlinks and \
                 special files are refused",
                path.display()
            );
        }
        if metadata.len() > Self::MAX_PROJECT_FILE_BYTES {
            bail!(
                "{} is {} bytes; a project type file may hold at most {} bytes (it is a label \
                 list, not a document)",
                path.display(),
                metadata.len(),
                Self::MAX_PROJECT_FILE_BYTES
            );
        }
        // Re-judge what was actually opened, not the path: a file swapped
        // between the lstat and the open is caught by the descriptor's own
        // metadata, and the read itself is capped, so no swap can turn this
        // into an unbounded read.
        let file =
            std::fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
        let opened = file
            .metadata()
            .with_context(|| format!("cannot stat {}", path.display()))?;
        if !opened.is_file() || opened.len() > Self::MAX_PROJECT_FILE_BYTES {
            bail!(
                "{} changed between the check and the open — run the command again",
                path.display()
            );
        }
        let mut text = String::new();
        file.take(Self::MAX_PROJECT_FILE_BYTES + 1)
            .read_to_string(&mut text)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if text.len() as u64 > Self::MAX_PROJECT_FILE_BYTES {
            bail!(
                "{} grew past the {} byte cap while being read — run the command again",
                path.display(),
                Self::MAX_PROJECT_FILE_BYTES
            );
        }
        let project: ProjectTypes = toml::from_str(&text)
            .map_err(|e| anyhow::anyhow!("invalid {}: {e}", path.display()))?;
        Ok(Some(project))
    }
}

/// Validate and normalize one label.
///
/// NFKC first (so `ＡＢ` and `AB` cannot become two labels), then a whitelist
/// of shape rather than of script: no whitespace, no control characters, no
/// `⟦`/`⟧` (token delimiters), no quotes or backslash (the label is embedded
/// in a prompt and in a JSON answer). Length is capped rather than truncated.
pub fn validate_label(label: &str) -> Result<String> {
    let normalized: String = label.nfkc().collect();
    let count = normalized.chars().count();
    if count == 0 {
        bail!("a structure type label cannot be empty");
    }
    if count > MAX_LABEL_CHARS {
        bail!(
            "structure type label {label:?} is {count} characters long; the cap is \
             {MAX_LABEL_CHARS}"
        );
    }
    for ch in normalized.chars() {
        if ch.is_whitespace() || ch.is_control() {
            bail!(
                "structure type label {label:?} may not contain whitespace or control characters"
            );
        }
        if matches!(ch, '⟦' | '⟧' | '"' | '\'' | '\\' | '`') {
            bail!(
                "structure type label {label:?} may not contain {ch:?}: it would break the \
                 token format or the structurer prompt"
            );
        }
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    #[test]
    fn the_built_in_table_is_the_documented_one() {
        let table = TypeTable::built_in();
        assert_eq!(table.labels(), s(BUILT_IN));
        assert_eq!(table.display("人名"), "人名");
        assert_eq!(table.display("作った型"), FALLBACK);
    }

    #[test]
    fn a_config_can_add_and_coarsen() {
        let table = TypeTable::from_config(&s(&["疾患", "検査"]), &s(&["数"])).unwrap();
        assert_eq!(table.display("疾患"), "疾患");
        assert!(!table.is_coarsened("疾患"));
        // Coarsening a built-in collapses it to the fallback, and a category the
        // output must not name is not offered to the structurer either.
        assert_eq!(table.display("数"), FALLBACK);
        assert!(!table.prompt_labels().contains(&"数"));
    }

    #[test]
    fn the_fallback_cannot_be_coarsened_or_redefined() {
        let error = TypeTable::from_config(&[], &s(&[FALLBACK])).unwrap_err();
        assert!(error.to_string().contains("fallback"), "{error}");
        let error = TypeTable::from_config(&s(&[FALLBACK]), &[]).unwrap_err();
        assert!(error.to_string().contains("redefine"), "{error}");
    }

    #[test]
    fn built_in_labels_are_not_redefinable() {
        let error = TypeTable::from_config(&s(&["人名"]), &[]).unwrap_err();
        assert!(error.to_string().contains("redefine"), "{error}");
    }

    #[test]
    fn coarsening_a_label_that_does_not_exist_is_an_error() {
        let error = TypeTable::from_config(&[], &s(&["製品"])).unwrap_err();
        assert!(error.to_string().contains("built-in"), "{error}");
    }

    #[test]
    fn a_project_file_may_add_and_coarsen() {
        let mut table = TypeTable::from_config(&[], &[]).unwrap();
        table
            .merge_project(ProjectTypes {
                types: s(&["疾患"]),
                coarsen: s(&["場所"]),
            })
            .unwrap();
        assert_eq!(table.display("疾患"), "疾患");
        assert_eq!(table.display("場所"), FALLBACK);
    }

    #[test]
    fn a_project_file_may_not_redefine_the_operators_labels() {
        let mut table = TypeTable::from_config(&s(&["疾患"]), &[]).unwrap();
        let error = table
            .merge_project(ProjectTypes {
                types: s(&["疾患"]),
                coarsen: vec![],
            })
            .unwrap_err();
        assert!(error.to_string().contains("already defined"), "{error}");
    }

    #[test]
    fn a_project_file_cannot_coarsen_a_label_it_could_not_see() {
        let mut table = TypeTable::from_config(&[], &[]).unwrap();
        let error = table
            .merge_project(ProjectTypes {
                types: vec![],
                coarsen: s(&["疾患"]),
            })
            .unwrap_err();
        assert!(error.to_string().contains("built-in"), "{error}");
    }

    #[test]
    fn labels_are_validated_against_the_prompt_and_token_shape() {
        for bad in ["", "   ", "人 名", "⟦人名⟧", "人\"名", "人\\名", "a\nb"] {
            assert!(validate_label(bad).is_err(), "{bad:?} was accepted");
        }
        let long = "あ".repeat(MAX_LABEL_CHARS + 1);
        assert!(validate_label(&long).is_err());
        // NFKC makes full-width and half-width the same label.
        assert_eq!(validate_label("ＡＢ").unwrap(), "AB");
    }

    #[test]
    fn a_duplicate_after_normalization_is_refused() {
        let error = TypeTable::from_config(&s(&["ＡＢ", "AB"]), &[]).unwrap_err();
        assert!(error.to_string().contains("twice"), "{error}");
    }

    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn scratch(name: &str) -> std::path::PathBuf {
        let unique = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mask-project-types-{}-{unique}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the scratch directory");
        dir
    }

    #[test]
    fn a_missing_project_file_loads_as_none() {
        let dir = scratch("missing");
        let loaded = ProjectTypes::load(&dir.join("mask.types.toml")).expect("loads");
        assert!(loaded.is_none(), "{loaded:?}");
    }

    #[test]
    fn a_small_project_file_loads() {
        let dir = scratch("small");
        let path = dir.join("mask.types.toml");
        std::fs::write(&path, "types = [\"疾患\"]\n").expect("writes");
        let loaded = ProjectTypes::load(&path).expect("loads").expect("present");
        assert_eq!(loaded.types, s(&["疾患"]));
    }

    #[test]
    fn an_oversized_project_file_is_refused() {
        // The run-4 finding structure-project-types-read-unbounded-follows-symlinks:
        // the read had no bound. A label list never needs 64 KiB.
        let dir = scratch("oversized");
        let path = dir.join("mask.types.toml");
        std::fs::write(&path, vec![b'a'; 64 * 1024 + 1]).expect("writes");
        let error = ProjectTypes::load(&path).unwrap_err();
        assert!(error.to_string().contains("at most"), "{error}");
    }

    #[test]
    fn a_directory_is_refused_as_a_project_file() {
        let dir = scratch("directory");
        let error = ProjectTypes::load(&dir).unwrap_err();
        assert!(error.to_string().contains("not a regular file"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_project_file_is_refused() {
        // The finding's shape: a link in the working directory used to be
        // followed with no bound (to /dev/zero it hung the command). The target
        // here is a small real file, so a regression fails fast instead of
        // hanging the suite.
        let dir = scratch("symlink");
        let target = dir.join("real.toml");
        std::fs::write(&target, "types = [\"疾患\"]\n").expect("writes");
        let link = dir.join("mask.types.toml");
        std::os::unix::fs::symlink(&target, &link).expect("symlinks");
        let error = ProjectTypes::load(&link).unwrap_err();
        assert!(error.to_string().contains("not a regular file"), "{error}");
    }
}
