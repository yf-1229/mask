#![allow(dead_code)]
//! Shared test helpers: temporary files, dictionaries, and the canary corpus.
//!
//! There is no HTTP harness here any more: 2.0 has no relay process, so the
//! tests drive the library and the binary directly.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Write a temporary file and return its path.
pub fn temp_file(name: &str, content: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    path.push(format!("mask-test-{}-{nanos}-{name}", std::process::id()));
    std::fs::write(&path, content).expect("cannot write temp file");
    path
}

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Create a fresh temporary directory and return it.
///
/// The CLI tests that write files (`mask notes.md`, `mask setup`) need a
/// directory of their own: the pid+nanos pair alone has collided within one
/// clock tick on Windows, and two tests sharing a directory would overwrite
/// each other's `_masked` output.
pub fn temp_dir(name: &str) -> PathBuf {
    let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "mask-test-{}-{nanos}-{seq}-{name}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).expect("cannot create temp dir");
    path
}

/// Distinguishes calls that land in the same clock tick. Windows'
/// `SystemTime::now()` resolution is coarse enough that parallel tests have
/// seen the same nanosecond; pid+nanos alone then made two tests share one
/// temporary dictionary, and the later write won (`dictionary_terms` 1
/// instead of 2).
static DICT_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

fn dict_file_path(nanos: u128) -> PathBuf {
    let seq = DICT_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "mask-test-{}-{nanos}-{seq}.tsv",
        std::process::id()
    ));
    path
}

/// Write a temporary dictionary file (TSV) and return its path.
pub fn dict_file<S: AsRef<str>, T: AsRef<str>>(terms: &[(S, T)]) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = dict_file_path(nanos);
    let content = terms
        .iter()
        .map(|(term, kind)| format!("{}\t{}", term.as_ref(), kind.as_ref()))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(&name, content).expect("cannot write dictionary");
    name
}

/// Write a config that points at `dictionary` (and, when given, extra text such
/// as a `[judge]` section), and return its path.
pub fn config_file(name: &str, dictionary: &std::path::Path, extra: &str) -> PathBuf {
    let text = format!(
        "[mask]\nuse_ner = true\ndictionary = {:?}\n\n[session]\ncapacity = 64\n{extra}\n",
        dictionary.display().to_string()
    );
    temp_file(name, &text)
}

// --- canary corpus -----------------------------------------------------------

use std::sync::OnceLock;

use mask::types::EntityType;

/// Known-PII Japanese samples for recall/restore regression, loaded from
/// `tests/corpus/canary.txt`. Each sample lists the entities that MUST be found
/// (recall gate). The corpus is data, not code: adding a case needs no Rust.
pub struct Canary {
    pub name: String,
    pub text: String,
    pub expected: Vec<(EntityType, String)>,
}

static CORPUS: OnceLock<Vec<Canary>> = OnceLock::new();

pub fn canaries() -> &'static [Canary] {
    CORPUS.get_or_init(|| parse_corpus(include_str!("../corpus/canary.txt")))
}

/// Parse the block format:
///
/// ```text
/// # case: name
/// text: the sentence
/// person: 山田太郎
/// phone: 090-1234-5678
/// ```
///
/// Blank lines and `#` comments are ignored; `key: value` splits at the first
/// colon, so `text:` may itself contain colons.
pub fn parse_corpus(source: &str) -> Vec<Canary> {
    let mut cases: Vec<Canary> = Vec::new();
    let mut current: Option<Canary> = None;
    for (index, raw) in source.lines().enumerate() {
        let line = raw.trim();
        let line_number = index + 1;
        if line.is_empty() || (line.starts_with('#') && !line.starts_with("# case:")) {
            continue;
        }
        if let Some(name) = line.strip_prefix("# case:") {
            if let Some(case) = current.take() {
                cases.push(case);
            }
            let name = name.trim();
            assert!(!name.is_empty(), "line {line_number}: empty case name");
            current = Some(Canary {
                name: name.to_string(),
                text: String::new(),
                expected: Vec::new(),
            });
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            panic!("line {line_number}: expected `key: value`");
        };
        let key = key.trim();
        let value = value.trim();
        let case = current
            .as_mut()
            .unwrap_or_else(|| panic!("line {line_number}: entry before a `# case:` header"));
        if key == "text" {
            case.text = value.to_string();
            continue;
        }
        let kind = EntityType::from_name(key)
            .unwrap_or_else(|| panic!("line {line_number}: unknown type {key:?}"));
        case.expected.push((kind, value.to_string()));
    }
    if let Some(case) = current.take() {
        cases.push(case);
    }
    cases
}

/// `(type, value)` pairs for a dictionary that makes the canary corpus
/// deterministic regardless of detection quality.
pub fn canary_terms() -> Vec<(String, String)> {
    canaries()
        .iter()
        .flat_map(|c| c.expected.iter())
        .map(|(kind, value)| (value.to_string(), kind.as_str().to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dict_file_paths_differ_within_the_same_clock_tick() {
        // Two calls with the same clock reading must not share a path; the
        // counter is what keeps parallel tests from overwriting each other.
        assert_ne!(dict_file_path(1), dict_file_path(1));
    }
}
