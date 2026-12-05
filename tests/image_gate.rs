//! Image policy tests: what happens to `image_url` parts and Anthropic image
//! blocks on their way upstream, under `drop` (default), `ocr` and `pass`.
//!
//! The OCR engine is faked here — the decision logic under test is the gate's,
//! and it must hold regardless of which engine produces the words. The real
//! PP-OCRv4 engine has its own `#[ignore]` test (below) that needs the model
//! files; the suite must stay green without them.

mod common;

use std::sync::Arc;

use common::{base_config, start_with, start_with_gate, MockKind};
use mask::gateway::config::GatewayConfig;
use mask::images::{ImageGate, ImageMode, ImageVerdict, OcrEngine, OcrError};
use serde_json::{json, Value};

/// 1×1 white PNG — the gate never decodes in these tests, only the fake does.
const TINY_PNG: &str = "data:image/png;base64,iVBORw0KGgo=";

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

fn image_content(text: &str) -> Value {
    json!({"role": "user", "content": [
        {"type": "text", "text": text},
        {"type": "image_url", "image_url": {"url": TINY_PNG}},
    ]})
}

fn ocr_gate(lines: Result<Vec<&str>, ()>) -> ImageGate {
    let lines = lines.map(|l| l.into_iter().map(str::to_string).collect());
    ImageGate::ocr(Arc::new(FakeEngine { lines }))
}

#[tokio::test]
async fn default_drops_image_and_notes_it() {
    let h = start_with(base_config(), MockKind::Echo).await;
    let response = h
        .post_json(
            "/v1/chat/completions",
            json!({"messages": [image_content("見て")]}),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("x-mask-images").unwrap(),
        "seen=1; passed=0; replaced=0; dropped=1"
    );

    // upstream saw text, a note — and no image part
    let sent = h.upstream.sent();
    let parts = sent["messages"][0]["content"].as_array().unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0]["type"], "text");
    assert_eq!(parts[0]["text"], "見て");
    assert_eq!(parts[1]["type"], "text");
    assert!(!sent.to_string().contains("image_url"), "{sent}");
}

#[tokio::test]
async fn default_drops_url_images_too() {
    // The OpenAI entrance historically forwarded image_url parts unexamined;
    // a URL image is now dropped like any other, and never fetched (SSRF).
    let h = start_with(base_config(), MockKind::Echo).await;
    let body = json!({"messages": [{"role": "user", "content": [
        {"type": "image_url", "image_url": {"url": "https://example.com/x.png"}},
    ]}]});
    let response = h.post_json("/v1/chat/completions", body).await;
    assert_eq!(response.status(), 200);
    let raw = h.upstream.sent_raw();
    assert!(!raw.contains("example.com"), "{raw}");
}

#[tokio::test]
async fn pass_mode_forwards_image_unchanged() {
    let config = GatewayConfig {
        image_mode: ImageMode::Pass,
        ..base_config()
    };
    let h = start_with(config, MockKind::Echo).await;
    let response = h
        .post_json(
            "/v1/chat/completions",
            json!({"messages": [image_content("見て")]}),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("x-mask-images").unwrap(),
        "seen=1; passed=1; replaced=0; dropped=0"
    );
    let sent = h.upstream.sent();
    assert_eq!(
        sent["messages"][0]["content"][1]["image_url"]["url"],
        TINY_PNG
    );
}

#[tokio::test]
async fn ocr_clean_image_passes_pixels() {
    let config = GatewayConfig {
        dictionary_path: Some(common::dict_file(&[("山田太郎", "person")])),
        ..base_config()
    };
    let h = start_with_gate(config, ocr_gate(Ok(vec!["請求書です"])), MockKind::Echo).await;
    let response = h
        .post_json(
            "/v1/chat/completions",
            json!({"messages": [image_content("見て")]}),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("x-mask-images").unwrap(),
        "seen=1; passed=1; replaced=0; dropped=0"
    );
    let sent = h.upstream.sent();
    assert_eq!(
        sent["messages"][0]["content"][1]["image_url"]["url"],
        TINY_PNG
    );
}

#[tokio::test]
async fn ocr_pii_image_is_replaced_by_masked_text() {
    let config = GatewayConfig {
        dictionary_path: Some(common::dict_file(&[("山田太郎", "person")])),
        ..base_config()
    };
    let h = start_with_gate(
        config,
        ocr_gate(Ok(vec!["担当者: 山田太郎"])),
        MockKind::Echo,
    )
    .await;
    let response = h
        .post_json(
            "/v1/chat/completions",
            json!({"messages": [image_content("見て")]}),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("x-mask-images").unwrap(),
        "seen=1; passed=0; replaced=1; dropped=0"
    );

    let sent = h.upstream.sent();
    let raw = h.upstream.sent_raw();
    assert!(
        !raw.contains("山田太郎"),
        "raw name reached upstream: {raw}"
    );
    let parts = sent["messages"][0]["content"].as_array().unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[1]["type"], "text");
    let text = parts[1]["text"].as_str().unwrap();
    assert!(text.contains("⟦人名"), "{text}");
}

#[tokio::test]
async fn ocr_unreadable_image_is_dropped() {
    // OCR failure, empty text, decode failure — all the same verdict: the
    // pixels never leave.
    let h = start_with_gate(base_config(), ocr_gate(Err(())), MockKind::Echo).await;
    let response = h
        .post_json(
            "/v1/chat/completions",
            json!({"messages": [image_content("見て")]}),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("x-mask-images").unwrap(),
        "seen=1; passed=0; replaced=0; dropped=1"
    );
    assert!(!h.upstream.sent_raw().contains("image_url"));
}

#[tokio::test]
async fn ocr_no_text_image_is_dropped() {
    // A photo with no readable text cannot be vouched for: fail closed.
    let h = start_with_gate(base_config(), ocr_gate(Ok(vec![])), MockKind::Echo).await;
    let response = h
        .post_json(
            "/v1/chat/completions",
            json!({"messages": [image_content("見て")]}),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("x-mask-images").unwrap(),
        "seen=1; passed=0; replaced=0; dropped=1"
    );
    assert!(!h.upstream.sent_raw().contains("image_url"));
}

#[tokio::test]
async fn anthropic_image_block_dropped_by_default() {
    let h = start_with(base_config(), MockKind::Echo).await;
    let body = json!({"model": "claude-x", "max_tokens": 10, "messages": [
        {"role": "user", "content": [
            {"type": "text", "text": "これを見て"},
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="}},
        ]},
    ]});
    let response = h.post_json("/v1/messages", body).await;
    assert_eq!(response.status(), 200);
    let raw = h.upstream.sent_raw();
    assert!(!raw.contains("image_url"), "{raw}");
}

#[tokio::test]
async fn anthropic_image_block_translates_when_passed() {
    let config = GatewayConfig {
        image_mode: ImageMode::Pass,
        ..base_config()
    };
    let h = start_with(config, MockKind::Echo).await;
    let body = json!({"model": "claude-x", "max_tokens": 10, "messages": [
        {"role": "user", "content": [
            {"type": "text", "text": "これを見て"},
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="}},
        ]},
    ]});
    let response = h.post_json("/v1/messages", body).await;
    assert_eq!(response.status(), 200);
    let sent = h.upstream.sent();
    let content = sent["messages"][0]["content"].as_array().unwrap();
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[1]["type"], "image_url");
    assert_eq!(
        content[1]["image_url"]["url"],
        "data:image/png;base64,iVBORw0KGgo="
    );
}

#[tokio::test]
async fn anthropic_image_url_source_is_dropped_under_every_mode() {
    // The gateway never fetches a client-chosen URL: SSRF.
    let config = GatewayConfig {
        image_mode: ImageMode::Pass,
        ..base_config()
    };
    let h = start_with(config, MockKind::Echo).await;
    let body = json!({"model": "claude-x", "max_tokens": 10, "messages": [
        {"role": "user", "content": [
            {"type": "text", "text": "これを見て"},
            {"type": "image", "source": {"type": "url", "url": "https://example.com/x.png"}},
        ]},
    ]});
    let response = h.post_json("/v1/messages", body).await;
    assert_eq!(response.status(), 200);
    let raw = h.upstream.sent_raw();
    assert!(!raw.contains("example.com"), "{raw}");
}

#[test]
fn config_rejects_unknown_image_mode() {
    let config = GatewayConfig::from_toml("[gateway]\nimages = \"sideways\"\n");
    assert!(config.is_err());
}

#[cfg(not(feature = "ocr"))]
#[test]
fn config_rejects_ocr_mode_without_the_feature() {
    // A binary built without the `ocr` feature must fail loudly instead of
    // silently treating "ocr" as "pass" — the operator asked for examination.
    let config = GatewayConfig::from_toml("[gateway]\nimages = \"ocr\"\n");
    let error = format!("{}", config.unwrap_err());
    assert!(error.contains("ocr"), "{error}");
}

#[cfg(feature = "ocr")]
#[test]
fn config_accepts_ocr_mode_with_the_feature() {
    let config = GatewayConfig::from_toml("[gateway]\nimages = \"ocr\"\n").unwrap();
    assert_eq!(config.image_mode, ImageMode::Ocr);
}

#[test]
fn data_url_splitting() {
    use mask::images::split_data_url;
    let (media, bytes) = split_data_url("data:image/png;base64,aGVsbG8=").expect("valid data url");
    assert_eq!(media, "image/png");
    assert_eq!(bytes, b"hello");
    assert!(split_data_url("https://example.com/x.png").is_none());
    assert!(split_data_url("data:image/png,raw").is_none());
}

#[test]
fn gate_verdicts_without_http() {
    use mask::detect::dictionary::UserDictionary;
    use mask::gateway::indicators::RequestMeasure;
    use mask::session::Session;

    let dictionary = UserDictionary::default();
    // Drop mode: pixels never leave, with a note.
    let gate = ImageGate::drop_all();
    let mut session = Session::new(dictionary.clone(), false);
    let mut measure = RequestMeasure::default();
    assert_eq!(
        gate.verdict(TINY_PNG, &mut session, &mut measure),
        ImageVerdict::Dropped(true)
    );

    // Pass mode: everything goes.
    let gate = ImageGate::pass_through();
    assert_eq!(
        gate.verdict(TINY_PNG, &mut session, &mut measure),
        ImageVerdict::Passed
    );
}

/// Real PP-OCRv4 models + a real fixture image. `#[ignore]`d because it
/// needs the model files (download them once, see README) and a release
/// build to run in reasonable time:
///
/// ```sh
/// MASK_OCR_MODELS=/path/to/ocr-models cargo test --release --features ocr \
///     --test image_gate real_ocr -- --ignored
/// ```
#[cfg(feature = "ocr")]
#[test]
#[ignore = "requires PP-OCRv4 model files (MASK_OCR_MODELS) and a release build"]
fn real_ocr_reads_and_the_gate_redacts() {
    use mask::detect::dictionary::UserDictionary;
    use mask::gateway::indicators::RequestMeasure;
    use mask::images::pp_ocr::PpOcrEngine;
    use mask::session::Session;
    use mask::types::EntityType;

    let dir = match std::env::var("MASK_OCR_MODELS") {
        Ok(dir) => std::path::PathBuf::from(dir),
        Err(_) => {
            eprintln!("skipping: set MASK_OCR_MODELS to the ocr-models directory");
            return;
        }
    };
    let engine = PpOcrEngine::load(&dir).expect("model files load");
    let png = std::fs::read("tests/corpus/ocr_ja.png").expect("fixture");

    let lines = engine
        .read_text(&png, "image/png")
        .expect("the fixture is a readable, ordinary screenshot");
    let text = lines.join("\n");
    assert!(text.contains("山田太郎"), "name not recognized: {text:?}");
    assert!(text.contains("090"), "phone not recognized: {text:?}");

    // The gate, with the same dictionary a gateway would carry, must swap
    // the pixels for masked text — the whole point of the feature.
    let dictionary = UserDictionary::from_terms([("山田太郎".to_string(), EntityType::Person)]);
    let gate = ImageGate::ocr(Arc::new(engine));
    let mut session = Session::new(dictionary, false);
    let mut measure = RequestMeasure::default();
    use base64::Engine;
    let data_url = format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(&png)
    );
    match gate.verdict(&data_url, &mut session, &mut measure) {
        ImageVerdict::Replaced(text) => {
            assert!(text.contains("⟦人名"), "{text}");
            assert!(!text.contains("山田太郎"), "{text}");
        }
        other => panic!("expected the image to be replaced, got {other:?}"),
    }
}
