//! The output gate: what is written must no longer carry a value mask detected.
//!
//! In 1.x the fail-closed layer sat in front of the network (the outbound leak
//! gate: no detected value may leave for the upstream API). There is no
//! upstream in 2.0, so the same control moved to the other end: nothing mask
//! *writes* — a `_masked` file, one file of a working copy, `mask check`'s
//! stdout, an audit's stdout — may still contain a value the session detected.
//!
//! The check is a positive control, not a second detector:
//!
//! - every raw value the session ever bound is compared **whole-word** against
//!   the NFKC-normalized output (`田中` matches `田中様`, not `田中町`)
//! - a hit means the masking layer left a real value somewhere the output keeps
//!   it, so the output is not written and the command exits 1
//! - the report is a line number and a value hash. Never the value: a report
//!   that repeated it would be the leak it is reporting.
//!
//! There is no "warn" mode and deliberately no flag to make one: the whole
//! point is that this control cannot be talked out of firing.

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use crate::normalize::normalize_key;

/// Shorter values are noise on their own, but output text is where a value is
/// *expected* to be gone, so this is only a floor against empty or
/// single-character entries in a hand-edited table.
pub const MIN_VALUE_LEN: usize = 2;

/// Administrative and derivational suffixes that turn a directly preceding
/// value into part of a longer word: `田中` in `田中町`, `東京` in `東京都`,
/// `根本` in `根本的`. The same collisions the detector's false-positive corpus
/// pins; kept conservative (a title character is not a compound here).
const COMPOUND_SUFFIXES: &[&str] = &[
    "町", "市", "区", "村", "郡", "県", "都", "府", "道", "駅", "線", "通", "沿", "的", "公園",
    "街道", "神社", "寺院", "城", "港", "空港", "庁",
];

/// Titles that start with a [`COMPOUND_SUFFIXES`] character (`山田市長` is a
/// person, not `山田市`). Checked first so the precision rule never swallows a
/// title; titles whose first character is not a compound suffix (`山田社長`)
/// need no special case.
const TITLES_AFTER_VALUE: &[&str] = &["市長", "区長", "町長", "村長", "知事", "駅長", "庁長"];

/// How many hits one report lists before it starts counting instead.
const REPORTED_PER_OUTPUT: usize = 20;

/// Bytes of sha256 shown in a report (8 hex characters).
const HASH_PREFIX_BYTES: usize = 4;

pub(crate) fn hash_prefix(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .take(HASH_PREFIX_BYTES)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// One value that survived masking, located only by line and hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateHit {
    /// Where the output was going (`notes_masked.md`, `stdout`, …).
    pub output: String,
    /// 1-based line in the output.
    pub line: usize,
    /// sha256 hex prefix of the offending value; the value itself is dropped.
    pub value_sha256_prefix: String,
}

impl GateHit {
    pub fn line_text(&self) -> String {
        format!(
            "  {}:{}  value sha256:{}",
            self.output, self.line, self.value_sha256_prefix
        )
    }
}

fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn is_ideograph(c: char) -> bool {
    matches!(
        c as u32,
        0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xF900..=0xFAFF | 0x20000..=0x2FA1F
    )
}

/// Whether `value` at `start` in `hay` is a whole word rather than a piece of a
/// longer token.
fn is_whole_word(hay: &str, value: &str, start: usize) -> bool {
    let end = start + value.len();
    let first = value.chars().next().expect("candidates are non-empty");
    let last = value.chars().next_back().expect("candidates are non-empty");
    // A digit edge is a *longer number*, not a longer word: `090-1234-5678`
    // inside `090-1234-56785` is the value the session bound, printed with one
    // more digit, and excusing it (as the word-character test below would)
    // suppresses the very thing this gate exists to catch.
    if last.is_ascii_digit()
        && hay[end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
    {
        return true;
    }
    if first.is_ascii_digit()
        && hay[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_digit())
    {
        return true;
    }
    if is_word_char(first) && hay[..start].chars().next_back().is_some_and(is_word_char) {
        return false;
    }
    if is_word_char(last) && hay[end..].chars().next().is_some_and(is_word_char) {
        return false;
    }
    if is_ideograph(last) {
        let rest = &hay[end..];
        let titled = TITLES_AFTER_VALUE
            .iter()
            .any(|title| rest.starts_with(title));
        if !titled
            && COMPOUND_SUFFIXES
                .iter()
                .any(|suffix| rest.starts_with(suffix))
        {
            return false;
        }
    }
    true
}

/// Every whole-word occurrence of a candidate, sorted by position (the longest
/// candidate wins at a start position: CJK has no spaces, so `田中町` must not
/// also report `田中`).
fn hits<'a>(hay: &str, candidates: &'a [String]) -> Vec<(usize, &'a String)> {
    let mut hits: Vec<(usize, &'a String)> = Vec::new();
    for value in candidates {
        for (start, _) in hay.match_indices(value.as_str()) {
            if is_whole_word(hay, value, start) {
                hits.push((start, value));
            }
        }
    }
    hits.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.len().cmp(&a.1.len())));
    hits
}

/// Scan one output for values the session knows. `values` must be
/// NFKC-normalized (the pseudonym table's `raw_values` is).
///
/// Returns one hit per offending value per output, with the first line it was
/// found on: a value repeated twenty times is one finding, not twenty.
pub fn scan(output: &str, text: &str, values: &[String]) -> Vec<GateHit> {
    scan_with_min_len(output, text, values, MIN_VALUE_LEN)
}

/// [`scan`] with an explicit minimum value length.
///
/// The ordinary-mode floor ([`MIN_VALUE_LEN`]) guards prose matching from
/// noise — single characters match everywhere — but a mode whose bindings can
/// legitimately be one character long (structure mode masks one-kanji nouns
/// and lone digits, and pushes every bound value here whatever its length)
/// needs the floor lowered to 1, so a bound value never goes unsearched.
/// Existing call sites keep [`scan`]'s behaviour; this variant exists for the
/// mode that needs the stricter floor.
pub fn scan_with_min_len(
    output: &str,
    text: &str,
    values: &[String],
    min_value_len: usize,
) -> Vec<GateHit> {
    let candidates: Vec<String> = values
        .iter()
        .filter(|value| value.chars().count() >= min_value_len)
        .cloned()
        .collect();
    if candidates.is_empty() {
        return Vec::new();
    }
    let hay = normalize_key(text);
    let mut seen: HashSet<&str> = HashSet::new();
    let mut found: Vec<GateHit> = Vec::new();
    let mut last_start: Option<usize> = None;
    for (start, value) in hits(&hay, &candidates) {
        // A longer candidate at this position already reported; skip its tail.
        if last_start == Some(start) {
            continue;
        }
        last_start = Some(start);
        if !seen.insert(value.as_str()) {
            continue;
        }
        found.push(GateHit {
            output: output.to_string(),
            line: line_of(&hay, start),
            value_sha256_prefix: hash_prefix(value.as_bytes()),
        });
    }
    found
}

/// 1-based line number of a byte offset.
fn line_of(text: &str, index: usize) -> usize {
    text[..index].bytes().filter(|byte| *byte == b'\n').count() + 1
}

/// What a name hit calls its location: printing the file name would print the
/// value the hit is about.
pub const NAME_GATE_LABEL: &str = "a file name this run would create";

/// The gate applied to the *names* mask is about to create, not to the bytes it
/// writes.
///
/// `mask 山田太郎.md` used to write `山田太郎_masked.md` and exit 0: the gate
/// read only the masked text, while the writer took the source file name
/// verbatim. A name is not prose — there is no whole-word excuse, and `_`, `.`
/// and `-` are its usual neighbours (`山田太郎_masked.md`) — so a value anywhere
/// inside a component mask itself creates is a leak of that value. Components
/// the operator already owns (the destination root, its parents) are not passed
/// here: they were not written by this run and refusing on them would make an
/// unrelated directory name block the export.
///
/// The report names no file: a hit's location *is* the value, so the label is a
/// placeholder and the hit carries the hash, exactly like the text gate.
pub fn scan_names(names: &[String], values: &[String]) -> Vec<GateHit> {
    let candidates: Vec<String> = values
        .iter()
        .filter(|value| value.chars().count() >= MIN_VALUE_LEN)
        .map(|value| normalize_key(value))
        .collect();
    let mut found: Vec<GateHit> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for name in names {
        let hay = normalize_key(name);
        for candidate in &candidates {
            if !hay.contains(candidate.as_str()) {
                continue;
            }
            if !seen.insert(candidate.as_str()) {
                continue;
            }
            found.push(GateHit {
                output: NAME_GATE_LABEL.to_string(),
                line: 1,
                value_sha256_prefix: hash_prefix(candidate.as_bytes()),
            });
        }
    }
    found
}

/// The report a refused write prints. Counts, line numbers and hashes only.
pub fn render(hits: &[GateHit], colorize: bool) -> String {
    let dim = |text: &str| {
        if colorize {
            format!("\x1b[2m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    };
    let mut lines = vec![format!(
        "  output gate     {} real value(s) survived masking — nothing was written",
        hits.len()
    )];
    for hit in hits.iter().take(REPORTED_PER_OUTPUT) {
        lines.push(dim(&hit.line_text()));
    }
    if hits.len() > REPORTED_PER_OUTPUT {
        lines.push(dim(&format!(
            "  … {} more",
            hits.len() - REPORTED_PER_OUTPUT
        )));
    }
    lines.push(
        "  next            register the term (`mask dict add <term> <type>`) and run it again; \
         the output stays unwritten until then"
            .to_string(),
    );
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|value| normalize_key(value)).collect()
    }

    #[test]
    fn a_file_name_that_carries_a_value_is_a_hit() {
        // `_`, `.` and `-` are the neighbours a name actually has, so there is
        // no whole-word test here: `山田太郎_masked.md` is the value, printed.
        let hits = scan_names(
            &[
                "山田太郎_masked.md".to_string(),
                "notes_masked.md".to_string(),
            ],
            &values(&["山田太郎"]),
        );
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].output, NAME_GATE_LABEL);
        // The report carries a hash and a placeholder, never the hit's location.
        assert!(!hits[0].line_text().contains("山田太郎"), "{hits:?}");
        assert_eq!(
            hits[0].value_sha256_prefix,
            hash_prefix("山田太郎".as_bytes())
        );
    }

    #[test]
    fn a_digit_edge_is_a_longer_number_not_a_longer_word() {
        // The whole-word test excuses a value followed by a word character, and
        // a digit is one: the bound number was therefore invisible inside the
        // longer run it was re-mentioned in.
        let hits = scan(
            "stdout",
            "連絡先 ⟦電話1⟧ / 予備 090-1234-56785",
            &values(&["090-1234-5678"]),
        );
        assert_eq!(hits.len(), 1, "{hits:?}");
        // The rest of the rule still applies: `田中` in `田中町` is a place.
        assert!(scan("stdout", "田中町", &values(&["田中"])).is_empty());
    }

    #[test]
    fn a_surviving_value_is_a_hit_with_its_line() {
        let text = "一行目\n山田太郎に連絡\n三行目\n";
        let hits = scan("out.txt", text, &values(&["山田太郎"]));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, 2);
        assert_eq!(hits[0].output, "out.txt");
        // The report never carries the value.
        let report = render(&hits, false);
        assert!(!report.contains("山田太郎"), "{report}");
        assert!(report.contains(&hits[0].value_sha256_prefix), "{report}");
    }

    #[test]
    fn a_token_in_place_of_the_value_is_clean() {
        let text = "⟦人名7⟧に連絡\n";
        assert!(scan("out.txt", text, &values(&["山田太郎"])).is_empty());
    }

    #[test]
    fn a_value_inside_a_longer_word_is_not_a_hit() {
        let text = "田中町に住む。東京都へ行く。根本的に違う。";
        assert!(scan("out.txt", text, &values(&["田中"])).is_empty());
        assert!(scan("out.txt", text, &values(&["東京"])).is_empty());
        assert!(scan("out.txt", text, &values(&["根本"])).is_empty());
    }

    #[test]
    fn a_title_after_a_place_suffix_is_a_hit() {
        // `山田市` is a place; `山田市長` is the person who runs it.
        let hits = scan("out.txt", "山田市長が来た", &values(&["山田"]));
        assert_eq!(hits.len(), 1, "{hits:?}");
    }

    #[test]
    fn an_ascii_value_must_not_touch_another_word_character() {
        let values = values(&["taro@example.com"]);
        assert!(scan("out.txt", "xtaro@example.com", &values).is_empty());
        assert!(scan("out.txt", "taro@example.comx", &values).is_empty());
        assert_eq!(scan("out.txt", "宛先: taro@example.com", &values).len(), 1);
    }

    #[test]
    fn full_and_half_width_variants_collapse() {
        let hits = scan("out.txt", "ＡＢＣ１２３", &values(&["ABC123"]));
        assert_eq!(hits.len(), 1, "{hits:?}");
    }

    #[test]
    fn an_explicit_floor_of_one_searches_single_character_values() {
        // The run-4 finding: structure mode binds one-character values (a
        // one-kanji noun, a lone digit) and pushes them here whatever their
        // length, but the default floor never searched for them, so a bound
        // value observably survived. The variant with an explicit floor of 1
        // closes that; the default `scan` keeps its ordinary-mode behaviour.
        let single = values(&["案"]);
        let text = "⟦その他名詞1⟧案";
        assert!(
            scan("out.txt", text, &single).is_empty(),
            "the default floor still skips single-character values"
        );
        let hits = scan_with_min_len("out.txt", text, &single, 1);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].line, 1);
        // The explicit floor is the only difference.
        assert_eq!(
            scan_with_min_len("out.txt", text, &single, MIN_VALUE_LEN),
            scan("out.txt", text, &single)
        );
        // A multi-character value behaves the same under both.
        let many = values(&["山田太郎"]);
        assert_eq!(
            scan_with_min_len("out.txt", "山田太郎", &many, 1),
            scan("out.txt", "山田太郎", &many)
        );
    }

    #[test]
    fn one_value_found_twice_is_one_finding() {
        let hits = scan("out.txt", "山田太郎\n山田太郎\n", &values(&["山田太郎"]));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].line, 1);
    }

    #[test]
    fn the_hash_is_stable_and_the_report_caps_itself() {
        let many: Vec<String> = (0..30).map(|n| format!("value{n}")).collect();
        let text = many.join("\n");
        let candidates: Vec<String> = many.iter().map(|value| normalize_key(value)).collect();
        let hits = scan("out.txt", &text, &candidates);
        assert_eq!(hits.len(), 30);
        let report = render(&hits, false);
        assert!(report.contains("… 10 more"), "{report}");
        assert_eq!(hits[0].value_sha256_prefix, hash_prefix(b"value0"));
    }
}
