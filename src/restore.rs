//! Restore layer: token -> original value.
//!
//! Pipeline applied to LLM output:
//! 1. Exact regex replacement of well-formed tokens.
//! 2. Repair of mutated tokens over any remaining `⟦fragment⟧`s. Structural core
//!    match first — lost/mangled brackets and junk chars are tolerated as long
//!    as the (label, id) pair is recoverable; the ID must be exact so we never
//!    bind a token to the wrong entity. Then edit-distance match, only for
//!    bracket-bounded fragments whose inner text does not parse as (label, id):
//!    boundaries are unambiguous there, so replacing the fragment is safe.
//! 3. Anything unrecoverable stays verbatim + warning flag. We never invent a
//!    value, and a well-formed token with an unknown ID is never fuzzy-matched
//!    to a near-ID token (that would resurrect a different person's name).

use std::sync::LazyLock;

use regex::Regex;

// One redaction surface for the whole process: the same sha256 prefix shape the
// outbound leak gate uses, so a log line and a block response identify a value
// the same way.
use crate::gateway::leakguard::hash_prefix;
use crate::normalize::normalize_key;
use crate::replace::{PseudonymMap, TOKEN_CLOSE, TOKEN_OPEN, TOKEN_OPEN_STR};
use crate::types::EntityType;

const FUZZY_MAX_DISTANCE: usize = 2;

/// Longest unterminated `⟦…` tail worth holding for the next chunk: open
/// bracket + the longest label (`カード`, `メール`; 3 chars) + up to 3 id
/// digits + closing bracket, plus [`FUZZY_MAX_DISTANCE`] so a token that is
/// merely corrupted (not truncated) can still be repaired once it completes.
const STREAM_TAIL_MAX: usize = 1 + 3 + 3 + 1 + FUZZY_MAX_DISTANCE;

fn token_re() -> &'static Regex {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        let labels = EntityType::ALL
            .iter()
            .map(|t| t.ja_label())
            .collect::<Vec<_>>()
            .join("|");
        Regex::new(&format!(
            "{}({})(\\d+){}",
            regex::escape(TOKEN_OPEN_STR),
            labels,
            regex::escape(&TOKEN_CLOSE.to_string())
        ))
        .unwrap()
    });
    &RE
}

fn fragment_re() -> &'static Regex {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(
            "{}[^{}\\n]*{}?",
            regex::escape(TOKEN_OPEN_STR),
            TOKEN_CLOSE,
            regex::escape(&TOKEN_CLOSE.to_string())
        ))
        .unwrap()
    });
    &RE
}

fn core_re() -> &'static Regex {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        let labels = EntityType::ALL
            .iter()
            .map(|t| t.ja_label())
            .collect::<Vec<_>>()
            .join("|");
        Regex::new(&format!(
            "{}[^{}\\n\\d]{{0,3}}({})[^{}\\n\\d]{{0,3}}(\\d{{1,3}})({})?",
            regex::escape(TOKEN_OPEN_STR),
            TOKEN_CLOSE,
            labels,
            TOKEN_CLOSE,
            regex::escape(&TOKEN_CLOSE.to_string())
        ))
        .unwrap()
    });
    &RE
}

/// Row-reduced Levenshtein with early cap, over characters.
pub fn levenshtein(a: &str, b: &str, cap: usize) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > cap {
        return cap + 1;
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        let mut row_min = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            let value = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
            cur.push(value);
            row_min = row_min.min(value);
        }
        if row_min > cap {
            return cap + 1;
        }
        prev = cur;
    }
    prev[b.len()]
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreResult {
    pub text: String,
    pub restored: u64,
    pub fuzzy_repaired: u64,
    pub unresolved_tokens: Vec<String>,
    pub warnings: Vec<String>,
}

/// Split a streaming buffer into `(safe_to_emit, keep_back)`.
///
/// A token or its opening bracket at the buffer tail may still be completed by
/// the next chunk, so anything that could be a token prefix is held back.
pub fn restore_stream_buffer(buffer: &str) -> (String, String) {
    let Some(last_open) = buffer.rfind(TOKEN_OPEN) else {
        return (buffer.to_string(), String::new());
    };
    let tail = &buffer[last_open..];
    if let Some(close) = tail.find(TOKEN_CLOSE) {
        let end = last_open + close + TOKEN_CLOSE.len_utf8();
        return (buffer[..end].to_string(), buffer[end..].to_string());
    }
    // unterminated token candidate: hold back while it could still complete
    if tail.chars().count() <= STREAM_TAIL_MAX {
        return (buffer[..last_open].to_string(), tail.to_string());
    }
    (buffer.to_string(), String::new())
}

/// Restore all tokens in `text` using the session mapping table.
pub fn restore(text: &str, pseudonyms: &PseudonymMap) -> RestoreResult {
    let mut result = RestoreResult {
        text: String::new(),
        ..Default::default()
    };

    // 1. exact tokens
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for m in token_re().find_iter(text) {
        out.push_str(&text[cursor..m.start()]);
        let token = m.as_str();
        match pseudonyms.restore_value(token) {
            Some(value) => {
                out.push_str(value);
                result.restored += 1;
            }
            None => {
                result.unresolved_tokens.push(token.to_string());
                out.push_str(token);
            }
        }
        cursor = m.end();
    }
    out.push_str(&text[cursor..]);
    result.text = out;

    // 2. mutated tokens
    repair_fragments(&mut result, pseudonyms);
    result
}

fn repair_fragments(result: &mut RestoreResult, pseudonyms: &PseudonymMap) {
    let known = pseudonyms.tokens();
    let text = result.text.clone();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;

    for m in fragment_re().find_iter(&text) {
        out.push_str(&text[cursor..m.start()]);
        cursor = m.end();
        let frag = m.as_str();

        if token_re().is_match(frag) && token_re().find(frag).is_some_and(|t| t.as_str() == frag) {
            // well-formed but unmapped: already collected at exact-restore
            // step. Never fuzzy-match a valid token shape to another entity.
            result
                .warnings
                .push(format!("unmapped token kept verbatim: {frag}"));
            out.push_str(frag);
            continue;
        }

        if let Some(core) = core_re().captures(frag) {
            let label = core.get(1).unwrap().as_str();
            let digits = core.get(2).unwrap().as_str();
            let token = format!("{TOKEN_OPEN}{label}{digits}{TOKEN_CLOSE}");
            match pseudonyms.restore_value(&token) {
                Some(value) => {
                    let start = core.get(0).unwrap().start();
                    let end = core.get(0).unwrap().end();
                    // junk after the id is original text and survives
                    out.push_str(&frag[..start]);
                    out.push_str(value);
                    out.push_str(&frag[end..]);
                    result.fuzzy_repaired += 1;
                    result
                        .warnings
                        .push(format!("repaired mutated token {frag} via {token}"));
                }
                None => {
                    result.unresolved_tokens.push(frag.to_string());
                    result.warnings.push(format!(
                        "token {frag} has unknown id {digits}; kept verbatim"
                    ));
                    out.push_str(frag);
                }
            }
            continue;
        }

        // bracket-bounded junk: fall back to edit distance
        if frag.starts_with(TOKEN_OPEN) && frag.ends_with(TOKEN_CLOSE) {
            let mut best: Option<&str> = None;
            let mut best_d = FUZZY_MAX_DISTANCE + 1;
            for token in &known {
                let d = levenshtein(frag, token, FUZZY_MAX_DISTANCE);
                if d < best_d {
                    best = Some(token);
                    best_d = d;
                }
            }
            if let Some(token) = best {
                if best_d <= FUZZY_MAX_DISTANCE {
                    if let Some(value) = pseudonyms.restore_value(token) {
                        result.fuzzy_repaired += 1;
                        result.warnings.push(format!(
                            "fuzzy-repaired token {frag} -> {token} (distance {best_d})"
                        ));
                        out.push_str(value);
                        continue;
                    }
                }
            }
        }

        result.unresolved_tokens.push(frag.to_string());
        result
            .warnings
            .push(format!("unresolved token kept verbatim: {frag}"));
        out.push_str(frag);
    }
    out.push_str(&text[cursor..]);
    result.text = out;
}

/// Bidirectional post-restore check:
/// - no token-shaped residue remains in the restored text
/// - raw entity values do not appear more often than the tokens restored (an
///   extra occurrence means the model emitted PII directly, i.e. either a
///   hallucination or data the detection layer never masked).
///
/// Returns warnings (empty list = clean).
///
/// Warnings are rendered from redacted material only — token, entity kind,
/// occurrence delta, character count, sha256 prefix — because every restore
/// sink logs them verbatim, and a log is an artefact a lower-trust reader can
/// reach (the same reason `guard` keeps the operator token off stderr). The
/// raw value stays where it already was: in the restored response the client
/// asked for, and in `mask check --explain` on the operator's terminal.
pub fn audit_output(text_before: &str, text_after: &str, pseudonyms: &PseudonymMap) -> Vec<String> {
    let mut warnings: Vec<String> = Vec::new();
    for m in fragment_re().find_iter(text_after) {
        let fragment = m.as_str();
        // A well-formed token is a pseudonym, not a value: naming it helps the
        // reader. Any other bracket-bounded fragment is model text and could
        // be the raw value itself, so only its shape is reported.
        let shown = if token_re()
            .find(fragment)
            .is_some_and(|token| token.as_str() == fragment)
        {
            fragment.to_string()
        } else {
            format!(
                "({} chars, sha256 {})",
                fragment.chars().count(),
                hash_prefix(fragment.as_bytes())
            )
        };
        warnings.push(format!("token residue in output: {shown}"));
    }
    let normalized_after = normalize_key(text_after);
    for rec in pseudonyms.records() {
        let restored_hits = text_before.matches(&rec.token).count();
        let value = normalize_key(&rec.value);
        if value.chars().count() < 2 {
            continue;
        }
        let leaked = normalized_after.matches(value.as_str()).count();
        if leaked > restored_hits {
            // `value` is the normalized form the leak gate hashes, so the same
            // value renders the same prefix on both reporting surfaces.
            warnings.push(format!(
                "raw entity value beyond restored occurrences: {} extra (token {}, kind {}, sha256 {})",
                leaked - restored_hits,
                rec.token,
                rec.kind.as_str(),
                hash_prefix(value.as_bytes())
            ));
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    /// A tracing writer that keeps what a formatter emitted, so a test can
    /// assert on the bytes a log sink would have received.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Log `warnings` exactly the way both restore sinks do (`restore: {w}`)
    /// and return everything the subscriber wrote.
    fn capture(warnings: &[String]) -> String {
        let buffer = Captured::default();
        let writer = {
            let buffer = buffer.clone();
            move || buffer.clone()
        };
        let subscriber = tracing_subscriber::fmt()
            .with_writer(writer)
            .with_ansi(false)
            .without_time()
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            for warning in warnings {
                tracing::warn!("restore: {warning}");
            }
        });
        let logged = buffer.0.lock().unwrap().clone();
        String::from_utf8(logged).expect("utf-8 log output")
    }

    /// The anomaly has to stay visible after redaction: token, kind, delta and
    /// hash prefix identify it, the value itself never reaches the log.
    #[test]
    fn a_re_mentioning_answer_is_logged_without_the_raw_value() {
        let mut map = PseudonymMap::new();
        let rec = map.assign(EntityType::Person, "山田太郎").unwrap();
        let warnings = audit_output(
            &format!("担当は{}様です", rec.token),
            "山田太郎様です。山田太郎です。",
            &map,
        );
        let anomaly: Vec<&String> = warnings
            .iter()
            .filter(|w| w.contains("beyond restored occurrences"))
            .collect();
        assert_eq!(anomaly.len(), 1, "{warnings:?}");

        let logged = capture(&warnings);
        assert!(
            !logged.contains("山田太郎"),
            "the raw value reached the log: {logged}"
        );
        assert!(logged.contains(&rec.token), "{logged}");
        assert!(logged.contains("person"), "{logged}");
        assert!(
            logged.contains(&hash_prefix("山田太郎".as_bytes())),
            "{logged}"
        );
    }

    /// A bracket-bounded residue that is not a well-formed token is model text:
    /// it could be the raw value, so only its shape is logged.
    #[test]
    fn a_non_token_residue_logs_a_hash_instead_of_the_text() {
        let mut map = PseudonymMap::new();
        map.assign(EntityType::Person, "山田太郎").unwrap();
        let warnings = audit_output("x", "残骸⟦山田太郎⟧残り", &map);
        assert!(
            warnings.iter().any(|w| w.contains("token residue")),
            "{warnings:?}"
        );
        let logged = capture(&warnings);
        assert!(!logged.contains("山田太郎"), "{logged}");
        assert!(
            logged.contains(&hash_prefix("⟦山田太郎⟧".as_bytes())),
            "{logged}"
        );
    }
}
