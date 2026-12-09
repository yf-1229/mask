//! Image files in a working copy: the pixels never leave, the words may.
//!
//! An image is an opaque second channel a text detector cannot read, so the
//! export policy is fixed and has no switch:
//!
//! - the pixels are **never** copied into a masked working copy. There is no
//!   `pass` mode: an image mask cannot vouch for is not delivered.
//! - with the `ocr` feature and its model files, the text inside the image is
//!   read and run through the same detector as any other text. If it contains
//!   nothing to mask it is written as `<name>.txt`; if it does, the *masked*
//!   text is written, so an agent keeps the content and loses the values.
//! - an image that cannot be read (decode failure, no text, engine error, too
//!   large) is excluded and counted. "Unreadable" fails closed; the report says
//!   so, and `--copy-unknown` is the one recorded way a human may copy a file
//!   the build could not examine.

// The engine and decoder pull in tract/png/zune-jpeg, so they exist only in
// `ocr` builds; the policy above stays in every build.
#[cfg(feature = "ocr")]
pub mod decode;
#[cfg(feature = "ocr")]
pub mod pp_ocr;

/// Reads text lines out of image bytes. Implemented by the PP-OCRv4 engine
/// (feature `ocr`) and by test fakes; keeping the trait out of the feature
/// gate means the default build carries the whole decision logic and the tests
/// exercise it without models.
pub trait OcrEngine: Send + Sync {
    /// Recognized lines of text, reading order. No boxes, no confidences: the
    /// export only needs the words, and the words must never be logged.
    fn read_text(&self, image: &[u8], media_type: &str) -> Result<Vec<String>, OcrError>;
}

/// Why an image could not be read. The export reports the reason as a count,
/// never as text (the reason itself could echo image content).
#[derive(Debug)]
pub enum OcrError {
    /// Unknown or unsupported media type.
    Unsupported,
    /// Payload or pixel budget exceeded (`(limit, actual)` bytes or pixels).
    TooLarge(u64, u64),
    /// Decode failure, engine failure, or no text found.
    Unreadable,
}
