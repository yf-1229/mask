//! Image policy: what happens to image content on its way upstream.
//!
//! Text crossing the gateway is always masked, but an image is a second,
//! opaque channel a text detector cannot read. The policy decides per image:
//!
//! - `Drop` (default): the pixels never leave. The detector cannot vouch for
//!   them, so they are not sent. Deny by default, same as path routing.
//! - `Ocr` (add-on feature): the text inside the image is read by OCR and run
//!   through the same detector as any other text. If it finds an entity, the
//!   pixels are still dropped — but the model receives the *masked* OCR text
//!   instead, so it keeps the content and loses the values. An image whose
//!   text cannot be read (decode failure, no text, engine error, too large)
//!   is dropped: "unreadable" must fail closed, not pass.
//! - `Pass`: forward unexamined. An explicit human decision recorded in
//!   `mask.toml`, like `gateway.leak_gate = "warn"`; never a default.
//!
//! Only `data:` URLs with base64 bytes are processed. Fetching a client-chosen
//! URL from the gateway would be an SSRF vector, so URL images are dropped
//! under every mode.

use std::sync::Arc;

use serde_json::Value;

use crate::gateway::indicators::RequestMeasure;
use crate::session::Session;

// The engine and decoder pull in tract/png/zune-jpeg, so they exist only in
// `ocr` builds; the policy above stays in every build.
#[cfg(feature = "ocr")]
pub mod decode;
#[cfg(feature = "ocr")]
pub mod pp_ocr;

/// How images are treated, from `gateway.images` in `mask.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageMode {
    /// Never forward pixels (default; the only fully fail-closed option).
    Drop,
    /// OCR the text, mask it, forward pixels only when the detector found
    /// nothing. Requires the `ocr` feature and its model files.
    Ocr,
    /// Forward unexamined. A human's explicit opt-out of the guarantee.
    Pass,
}

impl ImageMode {
    pub fn as_str(self) -> &'static str {
        match self {
            ImageMode::Drop => "drop",
            ImageMode::Ocr => "ocr",
            ImageMode::Pass => "pass",
        }
    }
}

/// Reads text lines out of image bytes. Implemented by the PP-OCRv4 engine
/// (feature `ocr`) and by test fakes; keeping the trait out of the feature
/// gate means the default build carries the whole decision logic and the
/// tests exercise it without models.
pub trait OcrEngine: Send + Sync {
    /// Recognized lines of text, reading order. No boxes, no confidences:
    /// the gate only needs the words, and the words must never be logged.
    fn read_text(&self, image: &[u8], media_type: &str) -> Result<Vec<String>, OcrError>;
}

/// Why an image could not be read. Displayed as a count in the indicators,
/// never as text (the reason itself could echo image content).
#[derive(Debug)]
pub enum OcrError {
    /// Unknown or unsupported media type / not a data URL.
    Unsupported,
    /// Payload or pixel budget exceeded (`(limit, actual)` bytes or pixels).
    TooLarge(u64, u64),
    /// Decode failure, engine failure, or no text found.
    Unreadable,
}

/// The per-image verdict, applied by [`ImageGate::verdict`].
#[derive(Debug, PartialEq, Eq)]
pub enum ImageVerdict {
    /// Forward the image as-is.
    Passed,
    /// Drop the pixels and send this text instead (already masked).
    Replaced(String),
    /// Drop the pixels. `true` inserts a neutral note so the model knows an
    /// image existed; `false` drops silently (matching pre-existing behavior
    /// where a note would change unrelated payloads).
    Dropped(bool),
}

/// Compiled image policy for one gateway process.
#[derive(Clone)]
pub struct ImageGate {
    mode: ImageMode,
    engine: Option<Arc<dyn OcrEngine>>,
}

impl ImageGate {
    /// The default posture: pixels never leave.
    pub fn drop_all() -> Self {
        ImageGate {
            mode: ImageMode::Drop,
            engine: None,
        }
    }

    /// Explicit pass-through, a human's `gateway.images = "pass"`.
    pub fn pass_through() -> Self {
        ImageGate {
            mode: ImageMode::Pass,
            engine: None,
        }
    }

    /// OCR mode with an engine (feature `ocr`); the engine is mandatory
    /// because unreadable must fail closed, and there is no closed-form
    /// "unreadable" without one.
    pub fn ocr(engine: Arc<dyn OcrEngine>) -> Self {
        ImageGate {
            mode: ImageMode::Ocr,
            engine: Some(engine),
        }
    }

    pub fn mode(&self) -> ImageMode {
        self.mode
    }

    /// Decide one image. `note` controls the placeholder on drop so callers
    /// that already have text can stay silent and vice versa.
    pub fn verdict(
        &self,
        source: &str,
        session: &mut Session,
        measure: &mut RequestMeasure,
    ) -> ImageVerdict {
        match self.mode {
            ImageMode::Pass => ImageVerdict::Passed,
            ImageMode::Drop => ImageVerdict::Dropped(true),
            ImageMode::Ocr => {
                let Some(engine) = self.engine.as_ref() else {
                    // Unreachable behind config validation; still fail closed.
                    return ImageVerdict::Dropped(true);
                };
                let Some((media_type, bytes)) = split_data_url(source) else {
                    return ImageVerdict::Dropped(true);
                };
                let lines = match engine.read_text(&bytes, &media_type) {
                    Ok(lines) => lines,
                    Err(_) => return ImageVerdict::Dropped(true),
                };
                if lines.iter().all(|l| l.trim().is_empty()) {
                    return ImageVerdict::Dropped(true);
                }
                let text = lines.join("\n");
                let Ok((masked, detected)) = session.masked(&text) else {
                    // Session full: the text cannot be masked, so the pixels
                    // and the raw words both stay local.
                    return ImageVerdict::Dropped(true);
                };
                if !detected.entities.is_empty() {
                    measure.masked += detected.entities.len() as u64;
                    ImageVerdict::Replaced(format!("[画像のテキスト（マスク済み）]\n{masked}"))
                } else {
                    ImageVerdict::Passed
                }
            }
        }
    }
}

/// Split a `data:<media_type>;base64,<payload>` URL into its parts. Anything
/// else (http(s) URLs, non-base64 data URLs) is `None` and fails closed.
pub fn split_data_url(source: &str) -> Option<(String, Vec<u8>)> {
    let rest = source.strip_prefix("data:")?;
    let (header, payload) = rest.split_once(',')?;
    let media_type = header.strip_suffix(";base64")?;
    if media_type.is_empty() {
        return None;
    }
    let cleaned: Vec<u8> = payload
        .bytes()
        .filter(|b| !b" \t\r\n".contains(b))
        .collect();
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(cleaned)
        .ok()?;
    Some((media_type.to_string(), bytes))
}

/// Neutral, PII-free note replacing a dropped image part. Fixed text so it
/// never echoes image content, and one image looks exactly like another.
pub fn dropped_note() -> &'static str {
    "[画像はゲートウェイが検証できなかったため省略しました]"
}

/// Apply the verdict to an OpenAI `image_url` part, returning the part to
/// forward (or `None` to remove it).
pub fn apply_verdict(verdict: ImageVerdict, part: &Value) -> Option<Value> {
    match verdict {
        ImageVerdict::Passed => Some(part.clone()),
        ImageVerdict::Replaced(text) => Some(serde_json::json!({ "type": "text", "text": text })),
        ImageVerdict::Dropped(true) => {
            Some(serde_json::json!({ "type": "text", "text": dropped_note() }))
        }
        ImageVerdict::Dropped(false) => None,
    }
}
