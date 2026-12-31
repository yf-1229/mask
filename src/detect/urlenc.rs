//! Detection view over URL percent-encoded text.
//!
//! A value pasted out of a URL query or a form-encoded body arrives as
//! `%XX` escapes (`taro%40example.com`, `090%2d1234%2d5678`), so the bytes the
//! detectors read are `%`, `4`, `0`, not the `@`. This view decodes the
//! escapes and keeps a per-character map back to the original bytes, so the
//! same detection layers run on the decoded text and a hit maps back to the
//! *whole* original escape run. Masking that span replaces the encoded form
//! with the ordinary mask token, which is plain UTF-8 — the surrounding text
//! structure is untouched.
//!
//! Boundary handling, fail-closed toward masking:
//!
//! - **Multi-byte UTF-8**: a run of consecutive `%XX` escapes is collected as
//!   bytes and decoded as UTF-8, so a percent-encoded name
//!   (`%E5%B1%B1%E7%94%B0…`) decodes to the name and the dictionary layer can
//!   match it. Every decoded char carries the whole run's original range.
//! - **Invalid UTF-8 or invalid escapes** (`%zz`, a trailing `%4`): not an
//!   escape — the `%` is emitted as an ordinary character and the rest reads
//!   as literal text, so the view cannot be talked into inventing a character
//!   the text does not contain. Undecodable bytes fall back to one Latin-1
//!   char per escape, keeping the map exact.
//! - Hex digits are accepted in either case (`%2d` and `%2D` are the same
//!   escape), matching what every URL decoder does.

/// Parse the two hex digits of a `%XX` escape at the start of `s` (which
/// begins with `%`). Returns the byte value.
fn hex2(rest: &str) -> Option<u8> {
    let hex = rest.get(..2)?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u8::from_str_radix(hex, 16).ok()
}

/// A URL-percent-decoded rendering of a text plus the map back to original
/// byte offsets. Mirrors [`crate::detect::json::JsonEscapeView`].
pub struct UrlPercentView {
    text: String,
    /// Byte offset in `text` at which each emitted char starts; the last entry
    /// is `text.len()`, so a span boundary always lands on an entry.
    byte_starts: Vec<usize>,
    /// Original byte range `(start, end)` each emitted char came from.
    orig: Vec<(usize, usize)>,
}

impl UrlPercentView {
    pub fn build(text: &str) -> Self {
        // Fast path: no percent sign anywhere means no escape to decode.
        if !text.contains('%') {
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
        // A run of consecutive `%XX` escapes is held as raw bytes until the
        // run ends, then decoded as one UTF-8 sequence.
        let mut run: Vec<(u8, usize, usize)> = Vec::new();
        fn flush_run(emitted: &mut Vec<(char, usize, usize)>, run: &mut Vec<(u8, usize, usize)>) {
            if run.is_empty() {
                return;
            }
            let (_, first_start, _) = run[0];
            let (_, _, last_end) = run[run.len() - 1];
            let bytes: Vec<u8> = run.iter().map(|(b, _, _)| *b).collect();
            match std::str::from_utf8(&bytes) {
                Ok(s) => {
                    // Valid UTF-8 (possibly one multi-byte char): every
                    // decoded char carries the whole run's original range, so
                    // a hit maps back over every escape in the run.
                    for c in s.chars() {
                        emitted.push((c, first_start, last_end));
                    }
                }
                Err(_) => {
                    // Not valid UTF-8: one Latin-1 char per escape, each with
                    // its own three-byte range. Nothing is hidden.
                    for (b, s, e) in run.drain(..) {
                        emitted.push((char::from(b), s, e));
                    }
                    run.clear();
                    return;
                }
            }
            run.clear();
        }
        while i < text.len() {
            if bytes[i] == b'%' {
                if let Some(b) = hex2(&text[i + 1..]) {
                    run.push((b, i, i + 3));
                    i += 3;
                    continue;
                }
            }
            flush_run(&mut emitted, &mut run);
            let c = text[i..].chars().next().expect("i is a char boundary");
            emitted.push((c, i, i + c.len_utf8()));
            i += c.len_utf8();
        }
        flush_run(&mut emitted, &mut run);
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

    /// The percent-decoded text the detection layers run on.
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
    fn percent_escapes_decode_case_insensitively() {
        let view = UrlPercentView::build("taro%40example.com");
        assert_eq!(view.text(), "taro@example.com");
        let view = UrlPercentView::build("090%2d1234%2D5678");
        assert_eq!(view.text(), "090-1234-5678");
    }

    #[test]
    fn utf8_runs_decode_to_one_char_covering_the_whole_run() {
        let view = UrlPercentView::build("%E5%B1%B1%E7%94%B0%E5%A4%AA%E9%83%8E");
        assert_eq!(view.text(), "山田太郎");
        let (s, e) = view.to_original_span(0, 3).unwrap();
        assert_eq!((s, e), (0, 36));
    }

    #[test]
    fn invalid_escapes_stay_literal() {
        let view = UrlPercentView::build("100% correct %zz %4");
        assert_eq!(view.text(), "100% correct %zz %4");
        assert!(view.is_identity("100% correct %zz %4"));
    }

    #[test]
    fn invalid_utf8_bytes_fall_back_to_latin1_per_escape() {
        let view = UrlPercentView::build("%FF%FE");
        assert_eq!(view.text(), "\u{FF}\u{FE}");
        let (s, e) = view.to_original_span(2, 4).unwrap();
        assert_eq!((s, e), (3, 6));
    }

    #[test]
    fn spans_map_back_over_the_escape_run() {
        let original = "mail taro%40example.com end";
        let view = UrlPercentView::build(original);
        let start = view.text().find("taro@example.com").unwrap();
        let end = start + "taro@example.com".len();
        let (s, e) = view.to_original_span(start, end).unwrap();
        assert_eq!(&original[s..e], "taro%40example.com");
    }

    #[test]
    fn text_without_percent_is_identity() {
        let view = UrlPercentView::build("普通の文章です。090-1234-5678");
        assert!(view.is_identity("普通の文章です。090-1234-5678"));
    }
}
