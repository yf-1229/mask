//! Image policy on the export path: pixels are never copied, and the words are
//! masked.
//!
//! The OCR engine is faked here — the policy under test is the export's, and it
//! must hold regardless of which engine produces the words. The real PP-OCRv4
//! engine has its own `#[ignore]` test that needs the model files; the suite
//! must stay green without them.

mod common;

use std::sync::Arc;

use mask::detect::dictionary::UserDictionary;
use mask::export::{export_tree, ExportOptions};
use mask::images::{OcrEngine, OcrError};
use mask::session::Session;
use mask::types::EntityType;

struct FakeEngine {
    lines: Result<Vec<String>, ()>,
}

impl OcrEngine for FakeEngine {
    fn read_text(&self, _image: &[u8], _media_type: &str) -> Result<Vec<String>, OcrError> {
        match &self.lines {
            Ok(lines) => Ok(lines.clone()),
            Err(_) => Err(OcrError::Unreadable),
        }
    }
}

fn engine(lines: Result<Vec<&str>, ()>) -> Option<Arc<dyn OcrEngine>> {
    Some(Arc::new(FakeEngine {
        lines: lines.map(|lines| lines.into_iter().map(str::to_string).collect()),
    }))
}

fn session() -> Session {
    Session::new(
        UserDictionary::from_terms(vec![("山田太郎".to_string(), EntityType::Person)]),
        true,
    )
}

/// A tiny PNG-shaped payload with a NUL byte, so it is not UTF-8 text.
const BINARY: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR";

fn tree(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let root = common::temp_dir(name);
    let src = root.join("raw");
    let dst = root.join("work");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("scan.png"), BINARY).unwrap();
    (src, dst)
}

#[test]
fn without_an_engine_an_image_is_excluded_and_pixels_never_copied() {
    let (src, dst) = tree("image-no-engine");
    let mut session = session();
    let report = export_tree(&mut session, &src, &dst, &ExportOptions::default()).expect("exports");

    assert!(report.masked.is_empty(), "{:?}", report.masked);
    assert_eq!(report.excluded.len(), 1, "{:?}", report.excluded);
    assert!(
        report.excluded[0]
            .reason
            .contains("pixels are never copied"),
        "{}",
        report.excluded[0].reason
    );
    assert!(!dst.join("scan.png").exists(), "pixels must not be copied");
}

#[test]
fn ocr_text_is_masked_and_written_while_the_pixels_stay_home() {
    let (src, dst) = tree("image-ocr");
    let mut session = session();
    let options = ExportOptions {
        ocr_engine: engine(Ok(vec!["担当は山田太郎です"])),
        ..ExportOptions::default()
    };
    let report = export_tree(&mut session, &src, &dst, &options).expect("exports");

    assert_eq!(report.masked, vec!["scan.png.txt".to_string()]);
    let written = std::fs::read_to_string(dst.join("scan.png.txt")).expect("text");
    assert!(written.contains('⟦'), "{written}");
    assert!(!written.contains("山田太郎"), "{written}");
    assert!(!dst.join("scan.png").exists(), "pixels must not be copied");
    assert_eq!(report.excluded.len(), 1, "{:?}", report.excluded);
    assert!(
        report.excluded[0]
            .reason
            .contains("masked text written alongside"),
        "{}",
        report.excluded[0].reason
    );
}

#[test]
fn ocr_text_without_anything_to_mask_is_still_written() {
    let (src, dst) = tree("image-ocr-clean");
    let mut session = session();
    let options = ExportOptions {
        ocr_engine: engine(Ok(vec!["会議は10時から"])),
        ..ExportOptions::default()
    };
    let report = export_tree(&mut session, &src, &dst, &options).expect("exports");
    assert_eq!(report.masked, vec!["scan.png.txt".to_string()]);
    let written = std::fs::read_to_string(dst.join("scan.png.txt")).expect("text");
    assert_eq!(written, "会議は10時から");
}

#[test]
fn an_unreadable_image_fails_closed() {
    for lines in [Err(()), Ok(vec!["   "])] {
        let (src, dst) = tree("image-unreadable");
        let mut session = session();
        let options = ExportOptions {
            ocr_engine: engine(lines),
            ..ExportOptions::default()
        };
        let report =
            export_tree(&mut session, &src, &dst, &options).expect("exports with an exclusion");
        assert!(report.masked.is_empty(), "{:?}", report.masked);
        assert_eq!(report.excluded.len(), 1, "{:?}", report.excluded);
        assert!(!dst.join("scan.png").exists());
        assert!(!dst.join("scan.png.txt").exists());
    }
}

#[test]
fn copy_unknown_is_the_recorded_way_to_take_a_binary_verbatim() {
    let (src, dst) = tree("image-copy-unknown");
    let mut session = session();
    let options = ExportOptions {
        copy_unknown: true,
        ..ExportOptions::default()
    };
    let report = export_tree(&mut session, &src, &dst, &options).expect("exports");

    assert_eq!(report.copied_unknown, vec!["scan.png".to_string()]);
    assert_eq!(std::fs::read(dst.join("scan.png")).expect("copied"), BINARY);
}

/// The real engine, when its model files are present. Ignored by default: the
/// suite must run without a 20 MB download.
#[cfg(feature = "ocr")]
#[test]
#[ignore]
fn the_real_engine_reads_a_rendered_page() {
    use mask::images::pp_ocr::PpOcrEngine;

    let models =
        std::env::var("MASK_OCR_MODELS").expect("MASK_OCR_MODELS names the model directory");
    let engine = PpOcrEngine::load(std::path::Path::new(&models)).expect("model files load");
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/corpus/ocr_ja.png"
    ))
    .expect("corpus image");
    let lines = engine
        .read_text(&bytes, "image/png")
        .expect("reads the page");
    assert!(!lines.is_empty(), "no text recognized");
}
