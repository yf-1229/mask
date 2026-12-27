//! The conservative fallback: what the detectors could not vouch for.
//!
//! The detectors are shaped like precision: a rule, a dictionary hit, a native
//! name detector. This module adds the opposite direction — a run of 2–4 kanji
//! left unmasked before an honorific (`山田様`, `鈴木一郎さん`, …), and a string
//! too random to be prose. On the masking entrances (the shell entrance and the
//! file export) they are masked like any other entity, because the failure this
//! project prefers is a needless pseudonym, never a value that leaves:
//! over-masking is visible in the report, a miss is not.
//!
//! `mask audit` uses the same scan as hints only. Its job is to point a human at
//! the term to register in the dictionary, and it never masks anything —
//! reporting is what a dictionary review needs.
//!
//! The rules are narrow on purpose. A hint that fires on every name-like word
//! would be ignored; a hint that fires on an honorific without a mask is a
//! near-certain miss in Japanese business text. Names written in kana, and
//! names longer than four characters, are out of scope; the README states it.

use crate::types::{DetectionResult, Entity, EntityType, Source, BAND_EXACT};

/// Honorifics that make an immediately preceding unmasked name suspicious.
///
/// Longest first so `先生` is not read as a one-character honorific if the list
/// ever grows to share a prefix.
const HONORIFICS: &[&str] = &[
    "先生",
    "ちゃん",
    "さん",
    "さま",
    "くん",
    "様",
    "氏",
    "殿",
    "君",
];

/// Shortest and longest kanji run treated as a name candidate.
const MIN_NAME: usize = 2;
const MAX_NAME: usize = 4;

/// Shortest run treated as a possible credential, and how many distinct
/// characters it needs before it reads as generated rather than written.
///
/// Blunt on both counts: a 32-character string that mixes letters with digits
/// and uses a dozen distinct characters is a key, a token or a digest. Prose
/// does not look like that, and a short hex id is not worth guessing about.
const MIN_SECRET: usize = 32;
const MIN_SECRET_DISTINCT: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuspicionKind {
    /// A 2–4 kanji run before an honorific that no detector claimed.
    HonorificName,
    /// A run of characters that looks generated: a key, a token, a digest.
    HighEntropy,
}

impl SuspicionKind {
    /// Human-readable, value-free description for the report.
    pub fn label(self) -> &'static str {
        match self {
            SuspicionKind::HonorificName => "unmasked name before an honorific",
            SuspicionKind::HighEntropy => "high-entropy string (key or token shaped)",
        }
    }

    /// What a masked span is recorded as, so the working copy says what was
    /// there and a later restore resolves it like anything else.
    pub fn entity_type(self) -> EntityType {
        match self {
            SuspicionKind::HonorificName => EntityType::Person,
            SuspicionKind::HighEntropy => EntityType::Secret,
        }
    }
}

/// One place worth a human's look. Offsets are byte offsets into the audited
/// text; the values themselves never enter the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Suspicion {
    pub start: usize,
    pub end: usize,
    /// 1-based line number of `start`.
    pub line: usize,
    pub kind: SuspicionKind,
}

/// Find every place the detectors left something they could not vouch for.
pub fn scan(text: &str, detected: &DetectionResult) -> Vec<Suspicion> {
    let mut found = scan_names(text, detected);
    found.extend(scan_secrets(text, detected));
    found.sort_by_key(|suspicion| suspicion.start);
    found
}

/// Entities for the suspicions a masking entrance is about to mask.
///
/// `Source::Suspect` because these are guesses, not findings: the local judge
/// gets to disagree, and a human gets to decide. A span may partially overlap
/// a detected entity (a phone rule that matched only the digit tail of a
/// key-shaped run); the masking entrances merge overlaps into their union, so
/// the whole span is masked either way. The low rank only decides between two
/// conservative claims.
pub fn entities(text: &str, suspicions: &[Suspicion]) -> Vec<Entity> {
    suspicions
        .iter()
        .map(|suspicion| {
            Entity::new(
                suspicion.kind.entity_type(),
                suspicion.start,
                suspicion.end,
                &text[suspicion.start..suspicion.end],
                BAND_EXACT,
                Source::Suspect,
            )
        })
        .collect()
}

/// An unmasked name candidate before an honorific.
fn scan_names(text: &str, detected: &DetectionResult) -> Vec<Suspicion> {
    let mut found: Vec<Suspicion> = Vec::new();
    for (index, _) in text.char_indices() {
        if honorific_at(text, index).is_none() {
            continue;
        }
        let start = kanji_run_start(text, index);
        let run = &text[start..index];
        let length = run.chars().count();
        if !(MIN_NAME..=MAX_NAME).contains(&length) {
            continue;
        }
        // Skip only when a detected entity *fully covers* the candidate run.
        // A partial overlap (a phone rule that matched the digit tail of a
        // longer key-shaped run, a dictionary hit on the surname half of a
        // name) says nothing about the uncovered part, so the whole candidate
        // stays a suspicion and the masking entrances mask all of it.
        if detected
            .entities
            .iter()
            .any(|entity| entity.start <= start && entity.end >= index)
        {
            continue;
        }
        found.push(Suspicion {
            start,
            end: index,
            line: line_of(text, start),
            kind: SuspicionKind::HonorificName,
        });
    }
    found
}

/// A run that reads as generated rather than written.
fn scan_secrets(text: &str, detected: &DetectionResult) -> Vec<Suspicion> {
    let mut found: Vec<Suspicion> = Vec::new();
    let mut start: Option<usize> = None;
    for (index, c) in text
        .char_indices()
        .chain(std::iter::once((text.len(), '\n')))
    {
        if is_secret_char(c) {
            start.get_or_insert(index);
            continue;
        }
        let Some(begin) = start.take() else {
            continue;
        };
        if !looks_generated(&text[begin..index]) {
            continue;
        }
        // Skip only when a detected entity *fully covers* the candidate run.
        // A partial overlap — a phone rule that matched only the digit tail of
        // a key-shaped run — leaves the rest of the run unverified, so the
        // whole run is reported and the masking entrances mask all of it.
        if detected
            .entities
            .iter()
            .any(|entity| entity.start <= begin && entity.end >= index)
        {
            continue;
        }
        found.push(Suspicion {
            start: begin,
            end: index,
            line: line_of(text, begin),
            kind: SuspicionKind::HighEntropy,
        });
    }
    found
}

/// The alphabet a key, a token or a digest is written in. Anything outside it
/// ends the run, so a Japanese sentence around a key is a boundary rather than
/// part of the candidate.
fn is_secret_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-')
}

fn looks_generated(run: &str) -> bool {
    let mut length = 0usize;
    let mut digits = 0usize;
    let mut letters = 0usize;
    let mut distinct = std::collections::BTreeSet::new();
    for c in run.chars() {
        length += 1;
        if c.is_ascii_digit() {
            digits += 1;
        } else if c.is_ascii_alphabetic() {
            letters += 1;
        }
        distinct.insert(c);
    }
    length >= MIN_SECRET && digits > 0 && letters > 0 && distinct.len() >= MIN_SECRET_DISTINCT
}

fn honorific_at(text: &str, index: usize) -> Option<&'static str> {
    HONORIFICS
        .iter()
        .find(|honorific| text[index..].starts_with(*honorific))
        .copied()
}

/// Start of the contiguous kanji run that ends at `end`.
fn kanji_run_start(text: &str, end: usize) -> usize {
    let mut start = end;
    for (offset, c) in text[..end].char_indices().rev() {
        if is_name_kanji(c) {
            start = offset;
        } else {
            break;
        }
    }
    start
}

/// Kanji, the repetition mark and the ideographic zero: the characters a
/// personal name is normally written with.
fn is_name_kanji(c: char) -> bool {
    matches!(c,
        '\u{4e00}'..='\u{9fff}'
        | '々' | '〇'
        | '\u{3400}'..='\u{4dbf}'
    )
}

fn line_of(text: &str, index: usize) -> usize {
    text[..index].bytes().filter(|byte| *byte == b'\n').count() + 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Entity, EntityType, Source, BAND_EXACT};

    fn detection(text: &str, spans: &[(usize, usize)]) -> DetectionResult {
        let entities = spans
            .iter()
            .map(|(start, end)| {
                Entity::new(
                    EntityType::Person,
                    *start,
                    *end,
                    &text[*start..*end],
                    BAND_EXACT,
                    Source::Dict,
                )
            })
            .collect();
        DetectionResult::new(text, entities)
    }

    fn lines(hints: &[Suspicion]) -> Vec<usize> {
        hints.iter().map(|hint| hint.line).collect()
    }

    #[test]
    fn flags_an_unmasked_name_before_an_honorific() {
        let text = "鈴木一郎様にご連絡ください。";
        let hints = scan(text, &detection(text, &[]));
        assert_eq!(hints.len(), 1);
        assert_eq!(&text[hints[0].start..hints[0].end], "鈴木一郎");
        assert_eq!(hints[0].line, 1);
        assert_eq!(hints[0].kind, SuspicionKind::HonorificName);
    }

    #[test]
    fn does_not_flag_a_detected_name() {
        let text = "鈴木一郎様にご連絡ください。";
        let hints = scan(text, &detection(text, &[(0, 12)]));
        assert!(hints.is_empty(), "{hints:?}");
    }

    #[test]
    fn does_not_flag_an_entity_that_covers_the_whole_phrase() {
        let text = "山田太郎様";
        let hints = scan(text, &detection(text, &[(0, 15)]));
        assert!(hints.is_empty(), "{hints:?}");
    }

    #[test]
    fn ignores_one_character_runs_and_long_runs() {
        let short = "お客様";
        assert!(scan(short, &detection(short, &[])).is_empty());
        let long = "株式会社山田太郎様";
        assert!(scan(long, &detection(long, &[])).is_empty());
    }

    #[test]
    fn ignores_kana_names() {
        // Documented limitation: the hint looks at kanji runs only.
        let text = "さくら様";
        assert!(scan(text, &detection(text, &[])).is_empty());
    }

    #[test]
    fn reports_every_line_number() {
        let text = "鈴木一郎様\n本文\n佐藤花子さん";
        let hints = scan(text, &detection(text, &[]));
        assert_eq!(lines(&hints), vec![1, 3]);
    }

    #[test]
    fn a_repeated_honorific_reports_once() {
        let text = "山田様";
        let hints = scan(text, &detection(text, &[]));
        assert_eq!(hints.len(), 1);
    }

    #[test]
    fn flags_a_key_shaped_string() {
        let text = "token: ghp_A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvWx\n";
        let hints = scan(text, &detection(text, &[]));
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert_eq!(hints[0].kind, SuspicionKind::HighEntropy);
        assert_eq!(hints[0].line, 1);
    }

    #[test]
    fn flags_a_digest_shaped_hex_string() {
        let text = "checksum 9f2c1d3e4a5b6c7d8e9f0a1b2c3d4e5f\n";
        let hints = scan(text, &detection(text, &[]));
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert_eq!(hints[0].kind, SuspicionKind::HighEntropy);
    }

    #[test]
    fn ignores_prose_short_ids_and_single_class_runs() {
        for text in [
            "本日の会議は中止します。\n",
            // Too short to guess about either way.
            "sha256: 9f2c1d\n",
            // Long, but one character class: a word, not a key.
            "internationalizationinternationalisierung\n",
            "1234567890123456789012345678901234567890\n",
        ] {
            let hints = scan(text, &detection(text, &[]));
            assert!(hints.is_empty(), "{text:?} -> {hints:?}");
        }
    }

    #[test]
    fn a_partially_detected_secret_run_is_flagged_whole() {
        // Reproduction: a phone rule matches only the digit tail of a longer
        // key-shaped run. The old skip-on-any-overlap left the alphabetic
        // prefix unmasked and unreported; the suspicion must span the whole
        // run so the masking entrances mask all of it.
        let text = "鍵はAb3dEf6hIjKlMnOpQrStUvWxYz0123456789です。";
        let run = "Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789";
        let run_start = text.find(run).unwrap();
        let phone_start = text.find("0123456789").unwrap();
        let hints = scan(text, &detection(text, &[(phone_start, phone_start + 10)]));
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert_eq!(hints[0].kind, SuspicionKind::HighEntropy);
        assert_eq!(hints[0].start, run_start);
        assert_eq!(hints[0].end, run_start + run.len());
        assert_eq!(&text[hints[0].start..hints[0].end], run);
    }

    #[test]
    fn a_fully_covered_secret_run_is_not_flagged() {
        let text = "鍵はAb3dEf6hIjKlMnOpQrStUvWxYz0123456789です。";
        let run = "Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789";
        let run_start = text.find(run).unwrap();
        let hints = scan(
            text,
            &detection(text, &[(run_start, run_start + run.len())]),
        );
        assert!(hints.is_empty(), "{hints:?}");
    }

    #[test]
    fn a_partially_detected_name_before_an_honorific_is_flagged_whole() {
        // A dictionary hit on the surname half of a name must not clear the
        // rest of the run before the honorific.
        let text = "山田太郎様";
        let hints = scan(text, &detection(text, &[(0, 6)]));
        assert_eq!(hints.len(), 1, "{hints:?}");
        assert_eq!(hints[0].kind, SuspicionKind::HonorificName);
        assert_eq!(&text[hints[0].start..hints[0].end], "山田太郎");
    }

    #[test]
    fn entities_are_recorded_under_the_right_type() {
        let text = "鈴木一郎様\n9f2c1d3e4a5b6c7d8e9f0a1b2c3d4e5f\n";
        let hints = scan(text, &detection(text, &[]));
        assert_eq!(hints.len(), 2, "{hints:?}");
        let found = entities(text, &hints);
        assert_eq!(found[0].kind, EntityType::Person);
        assert_eq!(&found[0].text, "鈴木一郎");
        assert_eq!(found[1].kind, EntityType::Secret);
    }
}
