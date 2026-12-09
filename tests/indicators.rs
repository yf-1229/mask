//! Indicator tests: `/status`, `X-Mask-*` headers, posture snapshot.
//!
//! The point of the indicators is reliability visibility, so these pin the
//! contract: counts only (never contents), stable shape, monotonic across
//! request types, and the same PII-free snapshot the website widget reads.

mod common;

use common::{base_config, chat_body, start, start_with, start_with_dict, MockKind};
use mask::gateway::config::GatewayConfig;
use serde_json::{json, Value};

fn config_with(terms: &[(&str, &str)]) -> GatewayConfig {
    GatewayConfig {
        dictionary_path: Some(common::dict_file(terms)),
        ..base_config()
    }
}

#[tokio::test]
async fn status_reports_posture_and_counts() {
    let h = start_with_dict(&[("山田太郎", "person")]).await;
    let response = h
        .post_json("/v1/chat/completions", chat_body("山田太郎さんの件"))
        .await;
    assert_eq!(response.status(), 200);

    let status: Value = h.get("/status").await.json().await.unwrap();
    assert_eq!(status["status"], "ok");
    let posture = &status["posture"];
    assert_eq!(posture["leak_gate"], "block");
    assert_eq!(posture["leak_gate_active"], true);
    assert_eq!(posture["session_scope"], "global");
    assert_eq!(posture["ner"], false);
    assert_eq!(posture["dictionary_terms"], 1);
    assert_eq!(posture["mapping_records"], 1);
    assert_eq!(posture["gateway_token"], false);
    // no allowlisted path beyond the one mask ships with: no weaker path
    assert_eq!(posture["passthrough_widened"], false);
    assert_eq!(posture["passthrough_allowlist"], json!(["/v1/models"]));

    let counts = &status["counts"];
    assert_eq!(counts["requests_total"], 1);
    assert_eq!(counts["entities_masked"], 1);
    assert_eq!(counts["tokens_restored"], 1); // the upstream echoed it back
    assert_eq!(counts["leak_blocks"], 0);
    assert_eq!(counts["tokens_unresolved"], 0);
}

/// A widened allowlist is the one posture change that creates a weaker path.
/// It has to be visible two ways: in the posture snapshot (so a panel or a
/// dashboard can read it) and on the response itself (so the client sees that
/// masking never ran on its request, not merely that nothing was masked).
#[tokio::test]
async fn widened_passthrough_is_visible_and_labelled() {
    let config = GatewayConfig {
        passthrough_allowlist: vec!["/v1/models".to_string(), "/v1/embeddings".to_string()],
        ..base_config()
    };
    let h = start_with(config, MockKind::Echo).await;

    // the mock upstream has no such route, so this is a 404 -- but a forwarded
    // 404, which is the point: it reached the upstream unmasked
    let response = h
        .post_json("/v1/embeddings", json!({"input": "hello", "model": "e"}))
        .await;
    assert_eq!(response.status(), 404);
    assert_eq!(response.headers()["x-mask-unmasked"], "true");
    assert_eq!(response.headers()["x-mask-masked"], "0");
    assert_eq!(response.headers()["x-mask-in"], "embeddings");

    let status: Value = h.get("/status").await.json().await.unwrap();
    assert_eq!(status["posture"]["passthrough_widened"], true);
    assert_eq!(
        status["posture"]["passthrough_allowlist"],
        json!(["/v1/models", "/v1/embeddings"])
    );
    assert_eq!(status["counts"]["passthrough_forwards"], 1);
}

/// The shipped allowlist is not a widening, and a request on it still carries
/// the label: "unmasked" is a fact about the route, not about the operator's
/// config choices.
#[tokio::test]
async fn default_passthrough_is_labelled_but_not_widened() {
    let h = start(MockKind::Echo).await;
    let response = h.get("/v1/models").await;
    assert_eq!(response.status(), 404);
    assert_eq!(response.headers()["x-mask-unmasked"], "true");

    let status: Value = h.get("/status").await.json().await.unwrap();
    assert_eq!(status["posture"]["passthrough_widened"], false);
}

#[tokio::test]
async fn uptime_is_a_number() {
    let h = start(MockKind::Echo).await;
    let status: Value = h.get("/status").await.json().await.unwrap();
    assert!(status["uptime_seconds"].is_number());
}

#[tokio::test]
async fn status_counts_are_counts_only() {
    let h = start_with_dict(&[("山田太郎", "person"), ("090-1234-5678", "phone")]).await;
    let response = h
        .post_json(
            "/v1/chat/completions",
            chat_body("山田太郎と090-1234-5678の件"),
        )
        .await;
    assert_eq!(response.status(), 200);
    let raw = h.get("/status").await.text().await.unwrap();
    assert!(!raw.contains("山田"), "{raw}");
    assert!(!raw.contains("090-"), "{raw}");
    assert!(!raw.contains('⟦'), "{raw}");
}

#[tokio::test]
async fn blocked_requests_show_up_in_counts() {
    let config = GatewayConfig {
        gateway_token: "tok".to_string(),
        dictionary_path: Some(common::dict_file(&[("山田太郎", "person")])),
        ..base_config()
    };
    let h = start_with(config, MockKind::Echo).await;

    // no token -> auth denied
    let response = h
        .post_json("/v1/chat/completions", json!({"messages": []}))
        .await;
    assert_eq!(response.status(), 401);

    // known PII in an unmasked field -> leak block
    let response = h
        .post_json_auth(
            "/v1/chat/completions",
            json!({
                "model": "m",
                "messages": [{"role": "user", "content": "山田太郎さんの件"}],
                "user": "山田太郎",
            }),
            "tok",
        )
        .await;
    assert_eq!(response.status(), 400);

    // non-allowlisted path -> 403
    let response = h
        .post_json_auth("/v1/embeddings", json!({"input": "x"}), "tok")
        .await;
    assert_eq!(response.status(), 403);

    let status: Value = h.get_auth("/status", "tok").await.json().await.unwrap();
    let counts = status["counts"].clone();
    assert_eq!(counts["auth_denied"], 1);
    assert_eq!(counts["leak_blocks"], 1);
    assert_eq!(counts["paths_denied"], 1);
    assert_eq!(counts["requests_blocked"], 3);
}

#[tokio::test]
async fn status_requires_gateway_token_when_set() {
    let config = GatewayConfig {
        gateway_token: "team-secret".to_string(),
        ..base_config()
    };
    let h = start_with(config, MockKind::Echo).await;
    assert_eq!(h.get("/status").await.status(), 401);

    let ok = h.get_auth("/status", "team-secret").await;
    assert_eq!(ok.status(), 200);

    // Anthropic-style header works too
    let ok = h
        .client
        .get(h.url("/status"))
        .header("x-api-key", "team-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
}

#[tokio::test]
async fn status_public_adds_cors() {
    let private = start(MockKind::Echo).await;
    let response = private.get("/status").await;
    assert!(response
        .headers()
        .get("access-control-allow-origin")
        .is_none());

    let config = GatewayConfig {
        status_public: true,
        ..base_config()
    };
    let public = start_with(config, MockKind::Echo).await;
    let response = public.get("/status").await;
    assert_eq!(
        response
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );
}

#[tokio::test]
async fn status_public_skips_token_when_opted_in() {
    let closed = start_with(
        GatewayConfig {
            gateway_token: "team-secret".to_string(),
            status_public: false,
            ..base_config()
        },
        MockKind::Echo,
    )
    .await;
    assert_eq!(closed.get("/status").await.status(), 401);
    assert_eq!(
        closed.get_auth("/status", "team-secret").await.status(),
        200
    );

    let open = start_with(
        GatewayConfig {
            gateway_token: "team-secret".to_string(),
            status_public: true,
            ..base_config()
        },
        MockKind::Echo,
    )
    .await;
    let response = open
        .client
        .get(open.url("/status"))
        .header("Origin", "http://site.test")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get("access-control-allow-origin")
            .unwrap(),
        "*"
    );
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["status"], "ok");
}

#[tokio::test]
async fn chat_response_carries_indicator_headers() {
    let h = start_with_dict(&[("山田太郎", "person")]).await;
    let response = h
        .post_json("/v1/chat/completions", chat_body("山田太郎さんの件"))
        .await;
    assert_eq!(response.status(), 200);
    let headers = response.headers();
    assert_eq!(headers.get("X-Mask").unwrap(), "on");
    assert_eq!(headers.get("X-Mask-In").unwrap(), "v1/chat");
    assert_eq!(headers.get("X-Mask-Leak-Gate").unwrap(), "block");
    assert_eq!(headers.get("X-Mask-Masked").unwrap(), "1");
    assert_eq!(headers.get("X-Mask-Restored").unwrap(), "1");
    assert_eq!(headers.get("X-Mask-Unresolved").unwrap(), "0");
    assert_eq!(headers.get("X-Mask-Fuzzy-Repaired").unwrap(), "0");
    assert_eq!(headers.get("X-Mask-Nonce").unwrap().len(), 12);
}

#[tokio::test]
async fn leak_blocked_response_is_marked() {
    let h = start_with_dict(&[("山田太郎", "person")]).await;
    let response = h
        .post_json(
            "/v1/chat/completions",
            json!({
                "model": "m",
                "messages": [{"role": "user", "content": "山田太郎さんの件"}],
                "user": "山田太郎",
            }),
        )
        .await;
    assert_eq!(response.status(), 400);
    assert_eq!(
        response.headers().get("X-Mask-Leak-Blocked").unwrap(),
        "true"
    );
}

/// Changed guarantee: `/healthz` used to answer with the upstream base URL and
/// the session scope to anyone who could reach the port. It is a liveness probe
/// now — `{"status":"ok"}` with no credentials — and the configuration-shaped
/// fields follow `/status`: only a caller holding `gateway.token` (or a
/// deployment that opted into `gateway.status_public`) sees them.
#[tokio::test]
async fn healthz_is_liveness_only_without_the_gateway_token() {
    let config = GatewayConfig {
        gateway_token: "team-secret".to_string(),
        ..base_config()
    };
    let h = start_with(config, MockKind::Echo).await;

    let response = h.get("/healthz").await;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await.unwrap();
    assert_eq!(
        body,
        json!({"status": "ok"}),
        "liveness answered, configuration withheld"
    );

    let body: Value = h
        .get_auth("/healthz", "team-secret")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["session_scope"], "global");
    assert!(body["upstream"].as_str().unwrap().contains("127.0.0.1"));
}

/// The existing `gateway.status_public` opt-in covers the health payload too:
/// a deployment that publishes its indicator snapshot may publish these two
/// configuration fields with it.
#[tokio::test]
async fn public_status_publishes_the_healthz_configuration_fields() {
    let config = GatewayConfig {
        gateway_token: "team-secret".to_string(),
        status_public: true,
        ..base_config()
    };
    let h = start_with(config, MockKind::Echo).await;
    let body: Value = h.get("/healthz").await.json().await.unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["session_scope"], "global");
    assert!(body["upstream"].as_str().unwrap().contains("127.0.0.1"));
}

/// With no token configured there is nothing to gate on — the same posture as
/// `/status`, and the same as the proxy entrances themselves.
#[tokio::test]
async fn healthz_reports_upstream_and_scope_without_a_token() {
    let h = start(MockKind::Echo).await;
    let body: Value = h.get("/healthz").await.json().await.unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["session_scope"], "global");
    assert!(body["upstream"].as_str().unwrap().contains("127.0.0.1"));
}

#[tokio::test]
async fn ner_posture_reflects_the_config() {
    let h = start_with(
        GatewayConfig {
            use_ner: true,
            ..base_config()
        },
        MockKind::Echo,
    )
    .await;
    let status: Value = h.get("/status").await.json().await.unwrap();
    assert_eq!(status["posture"]["ner"], true);
}

#[tokio::test]
async fn dictionary_terms_indicator_counts_entries() {
    let h = start_with(
        config_with(&[("山田太郎", "person"), ("○○銀行", "org")]),
        MockKind::Echo,
    )
    .await;
    let status: Value = h.get("/status").await.json().await.unwrap();
    assert_eq!(status["posture"]["dictionary_terms"], 2);
}

#[tokio::test]
async fn operator_can_count_leak_false_positives() {
    let config = GatewayConfig {
        gateway_token: "tok".to_string(),
        ..base_config()
    };
    let h = start_with(config, MockKind::Echo).await;

    // The counter is an operator action: same admin gate as export/import.
    let denied = h.post_json("/admin/leak/false-positive", json!({})).await;
    assert_eq!(denied.status(), 401);

    let ok = h
        .post_json_auth("/admin/leak/false-positive", json!({}), "tok")
        .await;
    assert_eq!(ok.status(), 200);
    let body: Value = ok.json().await.unwrap();
    assert_eq!(body["leak_false_positives"], 1);

    let status: Value = h.get_auth("/status", "tok").await.json().await.unwrap();
    assert_eq!(status["counts"]["leak_false_positives"], 1);
}
