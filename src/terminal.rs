//! Text that is about to be written to a terminal.
//!
//! A terminal is an *executing* sink: an OSC sequence writes the operator's
//! clipboard, a CSI/CR run moves the cursor and erases what was printed. mask
//! prints document text in exactly three places — the confirmation prompt's
//! value and context (`crate::judge::confirm`), `check --explain`'s raw-value
//! list, and `restore`'s restored text and repair warnings — and all are
//! slices of a document the operator was sent or of a working copy an agent
//! edited. Left unescaped, a document can choose what the human reads while
//! their answer is bound to the value behind the redraw, which is the failure
//! mask exists to prevent.
//!
//! So: every C0 byte (0x00–0x1f, 0x7f) and every C1 byte (0x80–0x9f) leaves
//! here escaped. ESC becomes `\e`, anything else control becomes `\u{XXXX}`.

/// Escape control bytes so printed text acts as text, not as terminal commands.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let code = c as u32;
        if c == '\u{1b}' {
            out.push_str("\\e");
        } else if c.is_control() || (0x80..=0x9f).contains(&code) {
            out.push_str(&format!("\\u{{{code:04x}}}"));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_escape_sequence_arrives_as_text() {
        let hostile = "鈴木一郎\u{1b}]52;c;QVRUQUNLRVI=\u{7}\u{1b}[3A\u{1b}[2K\r定期点検";
        let escaped = escape(hostile);
        assert!(!escaped.contains('\u{1b}'), "{escaped:?}");
        assert!(!escaped.contains('\u{7}'), "{escaped:?}");
        assert!(!escaped.contains('\r'), "{escaped:?}");
        assert!(escaped.contains("\\e]52;c;QVRUQUNLRVI="), "{escaped:?}");
        assert!(escaped.contains("\\u{0007}"), "{escaped:?}");
        assert!(escaped.contains("鈴木一郎"), "{escaped:?}");
    }

    #[test]
    fn ordinary_text_is_unchanged() {
        assert_eq!(
            escape("山田太郎 さん (090-1234-5678)"),
            "山田太郎 さん (090-1234-5678)"
        );
        assert_eq!(escape(""), "");
    }
}
