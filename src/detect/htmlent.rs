//! Detection view over XML/HTML character references.
//!
//! A value pasted out of an HTML page or an XML feed arrives as a character
//! reference (`taro&#64;example.com`, `taro&#x40;example.com`,
//! `taro&commat;example.com`), so the bytes the detectors read are `&`, `#`,
//! `6`, `4`, `;`, not the `@`. This view decodes the references and keeps a
//! per-character map back to the original bytes, so the same detection layers
//! run on the decoded text and a hit maps back to the *whole* original
//! reference. Masking that span replaces the encoded form with the ordinary
//! mask token, which is plain UTF-8 — the surrounding markup is untouched.
//!
//! Boundary handling, fail-closed toward masking:
//!
//! - **Numeric references** `&#123;` and `&#x1F600;` / `&#X1F600;` decode to
//!   the character they name (a code point outside the Unicode range decodes
//!   to U+FFFD over its own reference, so it can neither crash the decoder
//!   nor hide a detectable character).
//! - **Named references** cover the small set a mail/address value actually
//!   uses (`&commat;` and the predefined XML entities); an unknown name
//!   (`&foobar;`) is not a reference: the `&` is emitted as an ordinary
//!   character and the rest reads as literal text.
//! - **Malformed references** (no semicolon, empty digits) stay literal for
//!   the same reason.

/// The named references this view decodes. Deliberately small: each entry is
/// one a value can hide behind; anything else stays literal rather than
/// guessing at the full HTML5 table.
fn named_reference(name: &str) -> Option<char> {
    match name {
        "commat" => Some('@'),
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some('\u{00A0}'),
        _ => None,
    }
}

/// Decode the character reference at the start of `s` (which begins with
/// `&`). Returns the decoded char and how many bytes of `s` it consumed.
/// `None` when this is not a reference.
fn decode_reference(s: &str) -> Option<(char, usize)> {
    let rest = s.strip_prefix('&')?;
    let semi = rest.find(';')?;
    let body = &rest[..semi];
    if body.is_empty() {
        return None;
    }
    let (c, consumed) = if let Some(num) = body.strip_prefix('#') {
        let value = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u32::from_str_radix(hex, 16).ok()?
        } else {
            if !num.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            num.parse::<u32>().ok()?
        };
        (char::from_u32(value).unwrap_or('\u{FFFD}'), 1 + semi + 1)
    } else {
        (named_reference(body)?, 1 + semi + 1)
    };
    Some((c, consumed))
}

/// An HTML/XML-reference-decoded rendering of a text plus the map back to
/// original byte offsets. Mirrors [`crate::detect::json::JsonEscapeView`].
pub struct HtmlEntityView {
    text: String,
    /// Byte offset in `text` at which each emitted char starts; the last entry
    /// is `text.len()`, so a span boundary always lands on an entry.
    byte_starts: Vec<usize>,
    /// Original byte range `(start, end)` each emitted char came from.
    orig: Vec<(usize, usize)>,
}

impl HtmlEntityView {
    pub fn build(text: &str) -> Self {
        // Fast path: no ampersand anywhere means no reference to decode.
        if !text.contains('&') {
            return Self {
                text: text.to_string(),
                byte_starts: Vec::new(),
                orig: Vec::new(),
            };
        }
        let mut emitted: Vec<(char, usize, usize)> = Vec::new();
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < text.len() {
            if bytes[i] == b'&' {
                if let Some((c, consumed)) = decode_reference(&text[i..]) {
                    emitted.push((c, i, i + consumed));
                    i += consumed;
                    continue;
                }
            }
            let c = text[i..].chars().next().expect("i is a char boundary");
            emitted.push((c, i, i + c.len_utf8()));
            i += c.len_utf8();
        }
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

    /// The reference-decoded text the detection layers run on.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// True when no reference was decoded; the raw-text pass already ran on
    /// the identical string.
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
    fn numeric_references_decode_decimal_and_hex() {
        assert_eq!(
            HtmlEntityView::build("taro&#64;example.com").text(),
            "taro@example.com"
        );
        assert_eq!(
            HtmlEntityView::build("taro&#x40;example.com").text(),
            "taro@example.com"
        );
        assert_eq!(
            HtmlEntityView::build("taro&#X40;example.com").text(),
            "taro@example.com"
        );
    }

    #[test]
    fn named_references_decode() {
        assert_eq!(
            HtmlEntityView::build("taro&commat;example.com").text(),
            "taro@example.com"
        );
        assert_eq!(HtmlEntityView::build("a&amp;b").text(), "a&b");
    }

    #[test]
    fn hex_name_references_decode_to_one_char_per_reference() {
        let view = HtmlEntityView::build("&#x5c71;&#x7530;&#x592a;&#x90ce;");
        assert_eq!(view.text(), "山田太郎");
        let (s, e) = view.to_original_span(0, 3).unwrap();
        assert_eq!((s, e), (0, 8));
    }

    #[test]
    fn unknown_or_malformed_references_stay_literal() {
        let view = HtmlEntityView::build("a&foobar;b &#; &#xZZ; &commat");
        assert_eq!(view.text(), "a&foobar;b &#; &#xZZ; &commat");
        assert!(view.is_identity("a&foobar;b &#; &#xZZ; &commat"));
    }

    #[test]
    fn out_of_range_code_point_becomes_replacement_char() {
        let view = HtmlEntityView::build("&#x110000;");
        assert_eq!(view.text(), "\u{FFFD}");
    }

    #[test]
    fn spans_map_back_over_the_whole_reference() {
        let original = "mail taro&#64;example.com end";
        let view = HtmlEntityView::build(original);
        let start = view.text().find("taro@example.com").unwrap();
        let end = start + "taro@example.com".len();
        let (s, e) = view.to_original_span(start, end).unwrap();
        assert_eq!(&original[s..e], "taro&#64;example.com");
    }

    #[test]
    fn text_without_ampersand_is_identity() {
        let view = HtmlEntityView::build("普通の文章です。090-1234-5678");
        assert!(view.is_identity("普通の文章です。090-1234-5678"));
    }
}
