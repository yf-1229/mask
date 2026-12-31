//! Detection view over JSON `\uXXXX`-escaped text.
//!
//! `json.dumps(..., ensure_ascii=True)` (and most JSON encoders) write every
//! non-ASCII character as a six-byte `\uXXXX` escape, so a name inside an
//! embedded JSON document (`{"name": "\u5c71\u7530\u592a\u90ce"}`) never matches
//! a raw-text rule or the name lexicon — the bytes the detectors read are
//! `\`, `u`, `5`, `c`, …, not the name. This view decodes the escapes and keeps
//! a per-character map back to the original bytes, so the same detection
//! layers run on the decoded text and a hit maps back to the *whole* original
//! escape sequence. Masking that span replaces the escape form with the
//! ordinary mask token, which is plain UTF-8 inside a JSON string — the
//! document stays parseable.
//!
//! Boundary handling, all fail-closed toward masking:
//!
//! - **Surrogate pairs** (`\uD83D\uDE00`) decode to one character whose
//!   original range covers both escapes. A lone surrogate decodes to U+FFFD
//!   over its own six bytes: it can neither crash the decoder nor hide a
//!   detectable character.
//! - **Invalid escapes** (`\uZZZZ`, a truncated `\u5c7`) are not escapes: the
//!   backslash is emitted as an ordinary character and the rest reads as
//!   literal text, so the view cannot be talked into inventing a character
//!   the document does not contain.
//! - **Double escapes** (`\\u5c71`, an escaped backslash followed by `u5c71`)
//!   are decoded too: when a `\uXXXX` escape immediately follows a run of
//!   lone backslashes, the whole run is absorbed into the escape's original
//!   range and kept out of the decoded view, so the decoded characters still
//!   read as one token. Correct JSON semantics would leave `\u5c71` as literal text, but
//!   a downstream consumer that decodes twice would turn it into the
//!   character, so the fail-closed direction is to decode it here and mask
//!   the whole sequence. Over-masking literal text is the accepted cost.
//! - The simple escapes (`\n`, `\t`, `\"`, …) decode to the character they
//!   name; the normalized view built on top of this one then drops the line
//!   breaks, so a value split by an escaped newline still matches. `\\` is
//!   deliberately *not* decoded as a unit (see double escapes above).

/// What one `\uXXXX` escape decodes to.
enum Decoded {
    /// A single BMP character.
    Char(char),
    /// A surrogate pair decoded to one character.
    Pair(char),
    /// A lone surrogate: the replacement character, fail-closed.
    Replacement,
}

/// Parse the four hex digits of a `\uXXXX` escape whose `\u` prefix is at the
/// start of `s` (the part after `\u`).
fn hex4(rest: &str) -> Option<u16> {
    let hex = rest.get(..4)?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(hex, 16).ok()
}

/// Decode the `\uXXXX` escape at the start of `s` (which begins with `\`).
/// Returns the decoded value and how many bytes of `s` it consumed (6, or 12
/// for a surrogate pair). `None` when this is not a `\uXXXX` escape.
fn decode_unicode_escape(s: &str) -> Option<(Decoded, usize)> {
    let rest = s.strip_prefix('\\')?.strip_prefix('u')?;
    let value = hex4(rest)?;
    match value {
        0xD800..=0xDBFF => {
            // High surrogate: pair with an immediately following `\uDC00..=\uDFFF`.
            let tail = rest[4..]
                .strip_prefix('\\')
                .and_then(|t| t.strip_prefix('u'));
            let low = tail
                .and_then(hex4)
                .filter(|v| (0xDC00..=0xDFFF).contains(v));
            if let Some(low) = low {
                let combined = 0x10000 + ((value as u32 - 0xD800) << 10) + (low as u32 - 0xDC00);
                // The arithmetic lands on a valid scalar value by construction.
                return Some((
                    Decoded::Pair(char::from_u32(combined).unwrap_or('\u{FFFD}')),
                    12,
                ));
            }
            Some((Decoded::Replacement, 6))
        }
        0xDC00..=0xDFFF => Some((Decoded::Replacement, 6)),
        _ => Some((Decoded::Char(char::from_u32(value as u32)?), 6)),
    }
}

/// The two-character JSON escapes other than `\uXXXX` and `\\`: `\"` `\/`
/// `\b` `\f` `\n` `\r` `\t`. `\\` is intentionally absent so a following
/// `\uXXXX` still decodes (double-escape absorption).
fn decode_simple_escape(s: &str) -> Option<char> {
    let rest = s.strip_prefix('\\')?;
    match rest.chars().next()? {
        '"' => Some('"'),
        '/' => Some('/'),
        'b' => Some('\u{0008}'),
        'f' => Some('\u{000C}'),
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        _ => None,
    }
}

/// A JSON-escape-decoded rendering of a text plus the map back to original
/// byte offsets. Mirrors [`crate::detect::view::NormalizedView`].
pub struct JsonEscapeView {
    text: String,
    /// Byte offset in `text` at which each emitted char starts; the last entry
    /// is `text.len()`, so a span boundary always lands on an entry.
    byte_starts: Vec<usize>,
    /// Original byte range `(start, end)` each emitted char came from.
    orig: Vec<(usize, usize)>,
}

impl JsonEscapeView {
    pub fn build(text: &str) -> Self {
        // Fast path: no backslash anywhere means no escape to decode.
        if !text.contains('\\') {
            return Self {
                text: text.to_string(),
                byte_starts: Vec::new(),
                orig: Vec::new(),
            };
        }
        // (emitted char, original byte range) per emitted char.
        let mut emitted: Vec<(char, usize, usize)> = Vec::new();
        let bytes = text.as_bytes();
        let mut i = 0usize;
        // A run of lone backslashes is held back, not emitted: when a `\uXXXX`
        // escape starts exactly at the run's end, the whole run is absorbed
        // into the escape's original range (double escape) and kept out of
        // the view, so the decoded characters still read as one token. Any
        // other token flushes the run into the view as ordinary backslashes.
        let mut lone_run: Option<(usize, usize)> = None;
        fn flush_lone(
            emitted: &mut Vec<(char, usize, usize)>,
            lone_run: &mut Option<(usize, usize)>,
        ) {
            if let Some((s, e)) = lone_run.take() {
                for b in s..e {
                    emitted.push(('\\', b, b + 1));
                }
            }
        }
        while i < text.len() {
            if bytes[i] == b'\\' {
                if let Some((decoded, consumed)) = decode_unicode_escape(&text[i..]) {
                    let start = match lone_run {
                        Some((s, e)) if e == i => {
                            lone_run = None;
                            s
                        }
                        _ => {
                            flush_lone(&mut emitted, &mut lone_run);
                            i
                        }
                    };
                    let c = match decoded {
                        Decoded::Char(c) | Decoded::Pair(c) => c,
                        Decoded::Replacement => '\u{FFFD}',
                    };
                    emitted.push((c, start, i + consumed));
                    i += consumed;
                    continue;
                }
                if let Some(c) = decode_simple_escape(&text[i..]) {
                    flush_lone(&mut emitted, &mut lone_run);
                    emitted.push((c, i, i + 2));
                    i += 2;
                    continue;
                }
                // Lone backslash (invalid escape, or a run that no `\uXXXX`
                // follows): held in `lone_run` until the next token decides
                // whether it is absorbed or emitted as an ordinary character.
                lone_run = Some(match lone_run {
                    Some((s, e)) if e == i => (s, i + 1),
                    _ => (i, i + 1),
                });
                i += 1;
                continue;
            }
            flush_lone(&mut emitted, &mut lone_run);
            let c = text[i..].chars().next().expect("i is a char boundary");
            emitted.push((c, i, i + c.len_utf8()));
            i += c.len_utf8();
        }
        flush_lone(&mut emitted, &mut lone_run);
        let mut text_out = String::with_capacity(text.len());
        let mut byte_starts: Vec<usize> = Vec::with_capacity(emitted.len() + 1);
        let mut orig: Vec<(usize, usize)> = Vec::with_capacity(emitted.len());
        for (c, start, end) in emitted {
            byte_starts.push(text_out.len());
            text_out.push(c);
            orig.push((start, end));
        }
        byte_starts.push(text_out.len());
        Self {
            text: text_out,
            byte_starts,
            orig,
        }
    }

    /// The escape-decoded text the detection layers run on.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// True when no escape was decoded; the raw-text pass already ran on the
    /// identical string.
    pub fn is_identity(&self, text: &str) -> bool {
        self.byte_starts.is_empty() || self.text == text
    }

    /// Map a `(start, end)` byte span of the decoded text back to the
    /// original text's byte span, the same way
    /// [`crate::detect::view::NormalizedView::to_original_span`] does.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unicode_escapes_decode() {
        let view = JsonEscapeView::build(r#"{"name": "\u5c71\u7530\u592a\u90ce"}"#);
        assert_eq!(view.text(), "{\"name\": \"山田太郎\"}");
    }

    #[test]
    fn surrogate_pairs_decode_to_one_char() {
        let view = JsonEscapeView::build(r"\uD83D\uDE00");
        assert_eq!(view.text(), "\u{1F600}");
        let (s, e) = view.to_original_span(0, 4).unwrap();
        assert_eq!((s, e), (0, 12));
    }

    #[test]
    fn lone_surrogates_become_replacement_chars() {
        let view = JsonEscapeView::build(r"\uD83Dx");
        assert_eq!(view.text(), "\u{FFFD}x");
        let view = JsonEscapeView::build(r"\uDE00");
        assert_eq!(view.text(), "\u{FFFD}");
    }

    #[test]
    fn invalid_escapes_stay_literal() {
        let view = JsonEscapeView::build(r"\uZZZZ \u5c7");
        assert_eq!(view.text(), r"\uZZZZ \u5c7");
        assert!(view.is_identity(r"\uZZZZ \u5c7"));
    }

    #[test]
    fn double_escapes_are_absorbed_into_the_following_escape() {
        // `\\u5c71` decodes the `\u5c71` and absorbs the preceding backslash
        // into its original range, so masking the hit consumes both.
        let view = JsonEscapeView::build(r"\\u5c71\\u7530");
        // The lone backslashes are absorbed into the escape's original range
        // and kept out of the view, so the decoded name reads as one token.
        assert_eq!(view.text(), "山田");
        let (s, e) = view.to_original_span(0, 6).unwrap();
        assert_eq!((s, e), (0, 14));
        // A longer run of lone backslashes before the escape is absorbed whole.
        let view = JsonEscapeView::build(r"\\\u5c71");
        assert_eq!(view.text(), "山");
        let start = view.text().find('山').unwrap();
        let (s, e) = view.to_original_span(start, start + 3).unwrap();
        assert_eq!((s, e), (0, 8));
    }

    #[test]
    fn simple_escapes_decode_but_backslash_pairs_do_not_consume() {
        let view = JsonEscapeView::build(r#"a\nb\t\"q\""#);
        assert_eq!(view.text(), "a\nb\t\"q\"");
        let view = JsonEscapeView::build(r"\\");
        assert_eq!(view.text(), r"\\");
    }

    #[test]
    fn spans_map_back_over_the_whole_escape_sequence() {
        let original = r#"{"mail": "\u0074\u0061\u0072\u006f@example.com"}"#;
        let view = JsonEscapeView::build(original);
        let start = view.text().find("taro@example.com").unwrap();
        let end = start + "taro@example.com".len();
        let (s, e) = view.to_original_span(start, end).unwrap();
        assert_eq!(&original[s..e], r"\u0074\u0061\u0072\u006f@example.com");
    }

    #[test]
    fn text_without_backslashes_is_identity() {
        let view = JsonEscapeView::build("普通の文章です。090-1234-5678");
        assert!(view.is_identity("普通の文章です。090-1234-5678"));
    }
}
