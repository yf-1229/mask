//! Detection on a normalized *view* of the text.
//!
//! The same value can be written with full-width symbols (`＠`, `．`), homoglyph
//! substitutions (Cyrillic `а` for `a`), zero-width characters inserted inside a
//! token, exotic separators (`〜`, `・`, `.`), line breaks or combining marks.
//! The raw-text rules cannot see through those, so every detection layer also
//! runs on a normalized view: NFKC, accent/combining-mark stripping, confusable
//! mapping to ASCII, removal of zero-width/format characters and line breaks,
//! and unification of separator variants. A span found in the view is mapped
//! back to the original bytes and the *whole* original span is masked, so the
//! notation trick cannot hide the value.
//!
//! Offset mapping is per emitted character, so the original text's offsets are
//! never disturbed: entities carry the original slice as their text, which keeps
//! token sharing (same value -> same token), idempotency and determinism intact.
//!
//! Fail-closed by construction: normalization only ever makes the view *more*
//! ASCII-like, and a doubtful form is masked rather than excused.

use unicode_normalization::UnicodeNormalization;

use crate::detect::dictionary::UserDictionary;
use crate::detect::htmlent::HtmlEntityView;
use crate::detect::json::JsonEscapeView;
use crate::detect::ner::NativeNer;
use crate::detect::rules;
use crate::detect::suspect::{self, Suspicion};
use crate::detect::urlenc::UrlPercentView;
use crate::normalize::is_digit;
use crate::types::{DetectionResult, Entity};

/// A normalized rendering of a text plus the map back to original byte offsets.
pub struct NormalizedView {
    text: String,
    /// Byte offset in `text` at which each emitted char starts; the last entry
    /// is `text.len()`, so a regex span boundary always lands on an entry.
    byte_starts: Vec<usize>,
    /// Original byte range `(start, end)` each emitted char came from.
    orig: Vec<(usize, usize)>,
}

impl NormalizedView {
    pub fn build(text: &str) -> Self {
        // Per original char: NFKC (full-width -> half-width, ligatures, math
        // alphanumerics, canonical composition), then NFD (decompose accents)
        // so combining marks can be stripped. A multi-char expansion keeps the
        // original char's byte range on every emitted char.
        let mut emitted: Vec<(char, usize, usize)> = Vec::new();
        for (index, c) in text.char_indices() {
            let end = index + c.len_utf8();
            for nc in c.nfkc() {
                if is_accented_letter(nc) {
                    // Latin/Greek/Cyrillic precomposed letters: decompose and
                    // drop the accent so `é` reads as `e`. Other scripts keep
                    // their composed form — NFD would turn `す` into `は`+U+3099
                    // and stripping the mark would change the kana itself.
                    for dc in nc.nfd() {
                        if is_dropped(dc) || is_combining_mark(dc) {
                            continue;
                        }
                        emitted.push((map_char(dc), index, end));
                    }
                } else if is_dropped(nc) || is_combining_mark(nc) {
                    continue;
                } else {
                    emitted.push((map_char(nc), index, end));
                }
            }
        }
        // Collapse a run of two or more separator-ish chars (spaces and the
        // dash variants already unified to '-') into one '-', so a value split
        // as `090-1234 -\n 5678` still reads as one number in the view. The
        // collapsed char carries the whole run's original byte range, so a
        // match ending on it masks the run in the original text too.
        let mut text = String::with_capacity(text.len());
        let mut byte_starts: Vec<usize> = Vec::new();
        let mut orig: Vec<(usize, usize)> = Vec::new();
        let mut i = 0usize;
        while i < emitted.len() {
            let (c, start, end) = emitted[i];
            // A CSV writer escapes a quote inside a quoted field by doubling
            // it; used as a digit separator (`4242""4242…`) the raw rules
            // cannot see the number. A `""` pair flanked by digits is dropped
            // from the view, so the digit run reads as one token; the pair's
            // bytes stay inside the mapped span of any match over the run.
            if c == '"'
                && emitted.get(i + 1).is_some_and(|(n, _, _)| *n == '"')
                && emitted.get(i + 2).is_some_and(|(n, _, _)| is_digit(*n))
                && i > 0
                && is_digit(emitted[i - 1].0)
            {
                i += 2;
                continue;
            }
            if (c == ' ' || c == '-')
                && emitted
                    .get(i + 1)
                    .is_some_and(|(n, _, _)| *n == ' ' || *n == '-')
            {
                let mut j = i;
                let mut run_end = end;
                while emitted
                    .get(j + 1)
                    .is_some_and(|(n, _, _)| *n == ' ' || *n == '-')
                {
                    j += 1;
                    run_end = emitted[j].2;
                }
                byte_starts.push(text.len());
                text.push('-');
                orig.push((start, run_end));
                i = j + 1;
            } else {
                byte_starts.push(text.len());
                text.push(c);
                orig.push((start, end));
                i += 1;
            }
        }
        byte_starts.push(text.len());
        Self {
            text,
            byte_starts,
            orig,
        }
    }

    /// The normalized text the detection layers run on.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// True when normalization changed nothing; the raw-text pass already ran
    /// on the identical string, so the view pass would only duplicate it.
    pub fn is_identity(&self, text: &str) -> bool {
        self.text == text
    }

    /// Map a `(start, end)` byte span of the normalized text back to the
    /// original text's byte span. Interior dropped characters (zero-width,
    /// line breaks) are inside the span automatically.
    pub fn to_original_span(&self, start: usize, end: usize) -> Option<(usize, usize)> {
        if start >= end || end > self.text.len() {
            return None;
        }
        if !self.text.is_char_boundary(start) || !self.text.is_char_boundary(end) {
            return None;
        }
        let first = self.byte_starts.binary_search(&start).ok()?;
        let end_index = self.byte_starts.binary_search(&end).ok()?;
        if end_index == 0 || first >= end_index {
            return None;
        }
        let last = end_index - 1;
        let (orig_start, _) = self.orig[first];
        let (_, orig_end) = self.orig[last];
        Some((orig_start, orig_end))
    }
}

/// Zero-width, format and line-break characters: invisible in the rendered
/// text but enough to break a raw pattern. Line breaks are dropped (not
/// mapped) so a value split across lines reads as one token in the view; the
/// original span still covers the break, and masking it consumes the break.
fn is_dropped(c: char) -> bool {
    matches!(c,
        // C0 controls (incl. tab/line breaks) and DEL: invisible in the
        // rendered text, so a value split by one is one token in the view.
        '\u{0000}'..='\u{001F}' | '\u{007F}'
        | '\u{00AD}' | '\u{061C}' | '\u{0085}' | '\u{180E}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206F}'
        | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}'
        // Variation selectors (VS1-VS16 and the ideographic block):
        // formatting-only, they must not break a token apart.
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Precomposed letters whose accents are stripped in the view: Latin-1
/// Supplement and Latin Extended letters, Greek, Cyrillic. Kana and other
/// scripts are deliberately out of this set (see `NormalizedView::build`).
fn is_accented_letter(c: char) -> bool {
    matches!(c,
        '\u{00C0}'..='\u{024F}'
        | '\u{0370}'..='\u{03FF}'
        | '\u{0400}'..='\u{04FF}'
    )
}

/// Combining marks (Unicode Mn) for the scripts whose accents matter here.
/// Stripping them after NFD un-accents Latin text (`e` + U+0301, `é` -> `e`).
fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036F}'
        | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05BD}'
        | '\u{0610}'..='\u{061A}'
        | '\u{064B}'..='\u{065F}'
        | '\u{0670}'
        | '\u{06D6}'..='\u{06DC}'
        | '\u{0730}'..='\u{074A}'
        | '\u{07A6}'..='\u{07B0}'
        | '\u{0900}'..='\u{0902}'
        | '\u{093A}' | '\u{093C}'
        | '\u{0941}'..='\u{0948}'
        | '\u{094D}'
        | '\u{0951}'..='\u{0957}'
        | '\u{0962}' | '\u{0963}'
        | '\u{1AB0}'..='\u{1AFF}'
        | '\u{1DC0}'..='\u{1DFF}'
        | '\u{20D0}'..='\u{20FF}'
        | '\u{3099}'..='\u{309A}'
        | '\u{FE20}'..='\u{FE2F}'
    )
}

/// Separator unification and homoglyph mapping, applied after NFKC/NFD.
/// Dash-likes and dot-likes become `-`; lookalike letters become their ASCII
/// twin. NFKC already folded full-width and mathematical alphanumerics.
fn map_char(c: char) -> char {
    match c {
        '\u{2010}'..='\u{2015}'
        | '\u{2043}'
        | '\u{2212}'
        | '\u{301C}'
        | '\u{FE58}'
        | '\u{FE63}'
        | '\u{30FB}'
        | '\u{00B7}'
        | '\u{2027}' => '-',
        // Cyrillic lookalikes.
        '\u{0430}' => 'a', // а
        '\u{0435}' => 'e', // е
        '\u{0441}' => 'c', // с
        '\u{043E}' => 'o', // о
        '\u{0440}' => 'p', // р
        '\u{0455}' => 's', // ѕ
        '\u{0456}' => 'i', // і
        '\u{0458}' => 'j', // ј
        '\u{0445}' => 'x', // х
        '\u{0443}' => 'y', // у
        '\u{04BB}' => 'h', // һ
        // Greek lookalikes.
        '\u{03B1}' => 'a', // α
        '\u{03B5}' => 'e', // ε
        '\u{03BF}' => 'o', // ο
        '\u{03C1}' => 'p', // ρ
        '\u{03BD}' => 'v', // ν
        '\u{03C4}' => 't', // τ
        '\u{03B9}' => 'i', // ι
        '\u{03BA}' => 'k', // κ
        '\u{03C7}' => 'x', // χ
        '\u{03C5}' => 'u', // υ
        // Latin lookalikes.
        '\u{0131}' => 'i', // ı
        _ => c,
    }
}

/// Run every detection layer on a view text, in that text's coordinates.
fn layers_on(
    view_text: &str,
    dictionary: Option<&UserDictionary>,
    ner: Option<&NativeNer>,
) -> Vec<Entity> {
    let mut entities = rules::run_rule_detection(view_text);
    if let Some(dictionary) = dictionary {
        entities.extend(dictionary.scan(view_text));
    }
    if let Some(ner) = ner {
        entities.extend(ner.scan(view_text));
    }
    entities
}

/// Run every detection layer on a view text, with reasons, in that text's
/// coordinates.
fn layers_on_explained(
    view_text: &str,
    dictionary: Option<&UserDictionary>,
    ner: Option<&NativeNer>,
) -> Vec<(Entity, &'static str)> {
    let mut raw: Vec<(Entity, &'static str)> = rules::run_rule_detection_explained(view_text);
    if let Some(dictionary) = dictionary {
        raw.extend(
            dictionary
                .scan(view_text)
                .into_iter()
                .map(|entity| (entity, "dictionary (user-attested)")),
        );
    }
    if let Some(ner) = ner {
        raw.extend(ner.scan_explained(view_text));
    }
    raw
}

/// Re-span view-coordinate entities onto the original text through `map_span`.
fn remap(
    raw: Vec<(Entity, &'static str)>,
    original: &str,
    map_span: impl Fn(usize, usize) -> Option<(usize, usize)>,
) -> Vec<(Entity, &'static str)> {
    raw.into_iter()
        .filter_map(|(entity, reason)| {
            let (start, end) = map_span(entity.start, entity.end)?;
            let text = original.get(start..end)?;
            Some((
                Entity::new(
                    entity.kind,
                    start,
                    end,
                    text,
                    entity.confidence,
                    entity.source,
                ),
                reason,
            ))
        })
        .collect()
}

/// Every detection layer run on the normalized view, mapped back to the
/// original text. Used by [`crate::detect::detect`] in addition to the
/// raw-text pass.
pub fn scan(
    text: &str,
    dictionary: Option<&UserDictionary>,
    ner: Option<&NativeNer>,
) -> Vec<Entity> {
    scan_explained(text, dictionary, ner)
        .into_iter()
        .map(|(entity, _)| entity)
        .collect()
}

/// Like [`scan`], keeping the accepting layer's label for `--explain`.
///
/// Two passes, both mapped back to the original text: the normalized view of
/// the raw text, and — when the text carries JSON `\uXXXX` escapes — the
/// normalized view of the escape-decoded text, so an escaped name or email
/// inside an embedded JSON document is found and its whole escape sequence
/// is masked.
pub fn scan_explained(
    text: &str,
    dictionary: Option<&UserDictionary>,
    ner: Option<&NativeNer>,
) -> Vec<(Entity, &'static str)> {
    let mut out: Vec<(Entity, &'static str)> = Vec::new();
    let view = NormalizedView::build(text);
    if !view.is_identity(text) {
        out.extend(remap(
            layers_on_explained(view.text(), dictionary, ner),
            text,
            |s, e| view.to_original_span(s, e),
        ));
    }
    let json = JsonEscapeView::build(text);
    if !json.is_identity(text) {
        let decoded = NormalizedView::build(json.text());
        out.extend(remap(
            layers_on_explained(decoded.text(), dictionary, ner),
            text,
            |s, e| {
                decoded
                    .to_original_span(s, e)
                    .and_then(|(s, e)| json.to_original_span(s, e))
            },
        ));
    }
    // URL percent-encoding (`%40` for `@`, `%E5%B1%B1…` for a name): the same
    // layers run on the percent-decoded view, and a hit maps back over the
    // whole escape run.
    let url = UrlPercentView::build(text);
    if !url.is_identity(text) {
        let decoded = NormalizedView::build(url.text());
        out.extend(remap(
            layers_on_explained(decoded.text(), dictionary, ner),
            text,
            |s, e| {
                decoded
                    .to_original_span(s, e)
                    .and_then(|(s, e)| url.to_original_span(s, e))
            },
        ));
    }
    // XML/HTML character references (`&#64;`, `&#x40;`, `&commat;`): same idea.
    let html = HtmlEntityView::build(text);
    if !html.is_identity(text) {
        let decoded = NormalizedView::build(html.text());
        out.extend(remap(
            layers_on_explained(decoded.text(), dictionary, ner),
            text,
            |s, e| {
                decoded
                    .to_original_span(s, e)
                    .and_then(|(s, e)| html.to_original_span(s, e))
            },
        ));
    }
    out
}

/// One suspicion-scan pass over a view text, with spans mapped back to the
/// original text through `map_span`.
fn suspect_scan_pass(
    original: &str,
    view_text: &str,
    dictionary: Option<&UserDictionary>,
    ner: Option<&NativeNer>,
    map_span: impl Fn(usize, usize) -> Option<(usize, usize)>,
) -> Vec<Suspicion> {
    let detected =
        DetectionResult::new(view_text.to_string(), layers_on(view_text, dictionary, ner));
    suspect::scan(view_text, &detected)
        .into_iter()
        .filter_map(|suspicion| {
            let (start, end) = map_span(suspicion.start, suspicion.end)?;
            if start >= end
                || end > original.len()
                || !original.is_char_boundary(start)
                || !original.is_char_boundary(end)
            {
                return None;
            }
            let line = original[..start]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count()
                + 1;
            Some(Suspicion {
                start,
                end,
                line,
                kind: suspicion.kind,
            })
        })
        .collect()
}

/// The conservative suspicion scan (names before honorifics, key-shaped
/// strings) run on the normalized view, with spans mapped back to the
/// original text. A key broken by zero-width characters is invisible to the
/// raw-text scan, which stops the run at the invisible char. The same scan
/// also runs on the JSON-escape-decoded view, so an escaped key or name inside
/// embedded JSON is reported too.
pub fn suspect_scan(
    text: &str,
    dictionary: Option<&UserDictionary>,
    ner: Option<&NativeNer>,
) -> Vec<Suspicion> {
    let mut out: Vec<Suspicion> = Vec::new();
    let view = NormalizedView::build(text);
    if !view.is_identity(text) {
        out.extend(suspect_scan_pass(
            text,
            view.text(),
            dictionary,
            ner,
            |s, e| view.to_original_span(s, e),
        ));
    }
    let json = JsonEscapeView::build(text);
    if !json.is_identity(text) {
        let decoded = NormalizedView::build(json.text());
        out.extend(suspect_scan_pass(
            text,
            decoded.text(),
            dictionary,
            ner,
            |s, e| {
                decoded
                    .to_original_span(s, e)
                    .and_then(|(s, e)| json.to_original_span(s, e))
            },
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fullwidth_email_collapses_to_ascii() {
        let view = NormalizedView::build("ｕｓｅｒ＠ｅｘａｍｐｌｅ．ｃｏｍ");
        assert_eq!(view.text(), "user@example.com");
    }

    #[test]
    fn zero_width_and_line_breaks_are_dropped() {
        let view = NormalizedView::build("us\u{200B}er@\nexample.com");
        assert_eq!(view.text(), "user@example.com");
    }

    #[test]
    fn homoglyphs_map_to_ascii() {
        let view = NormalizedView::build("user@ex\u{0430}mple.c\u{043E}m");
        assert_eq!(view.text(), "user@example.com");
    }

    #[test]
    fn separator_variants_unify_and_runs_collapse() {
        let view = NormalizedView::build("090〜1234‒5678");
        assert_eq!(view.text(), "090-1234-5678");
        let view = NormalizedView::build("090-1234 -\n 5678");
        assert_eq!(view.text(), "090-1234-5678");
    }

    #[test]
    fn combining_marks_are_stripped() {
        let view = NormalizedView::build("cafe\u{0301}@example.com");
        assert_eq!(view.text(), "cafe@example.com");
        let view = NormalizedView::build("caf\u{E9}@example.com");
        assert_eq!(view.text(), "cafe@example.com");
    }

    #[test]
    fn spans_map_back_over_dropped_characters() {
        let original = "連絡先: us\u{200B}er@example.com です";
        let view = NormalizedView::build(original);
        let start = view.text().find("user@example.com").unwrap();
        let end = start + "user@example.com".len();
        let (s, e) = view.to_original_span(start, end).unwrap();
        assert_eq!(&original[s..e], "us\u{200B}er@example.com");
    }

    #[test]
    fn identity_view_reports_unchanged_text() {
        let text = "普通の文章です。090-1234-5678";
        let view = NormalizedView::build(text);
        assert!(view.is_identity(text));
    }
}
