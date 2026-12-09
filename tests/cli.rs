//! CLI tests: pure rendering plus the real binary.
//!
//! `render_status` is the same function the website widget contract relies on,
//! and `mask check` must work with no network at all (detection only).

mod common;

use std::process::Command;

use mask::cli::{render_check, render_session, render_status};
use mask::detect::detect;
use mask::detect::dictionary::UserDictionary;
use mask::types::EntityType;
use serde_json::json;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mask"))
}

#[test]
fn render_status_panel_lights() {
    let snapshot = json!({
        "status": "ok",
        "uptime_seconds": 42.0,
        "posture": {
            "leak_gate": "block",
            "leak_gate_active": true,
            "session_scope": "global",
            "ner": true,
            "dictionary_terms": 3,
            "mapping_records": 7,
            "gateway_token": true,
        },
        "counts": {
            "requests_total": 12,
            "entities_masked": 34,
            "tokens_restored": 30,
            "leak_blocks": 1,
            "paths_denied": 2,
            "auth_denied": 0,
            "tokens_unresolved": 0,
        },
    });
    let text = render_status(&snapshot, false);
    assert!(
        text.contains("leak gate") && text.contains("fail-closed"),
        "{text}"
    );
    assert!(
        text.contains("global") && text.contains("7 records"),
        "{text}"
    );
    assert!(text.contains("built-in name detection on"), "{text}");
    assert!(text.contains("required (both entrances)"), "{text}");
    assert!(text.contains("34"), "{text}");
    // no ANSI escape sequences when colorize is off
    assert!(!text.contains('\u{1b}'), "{text}");
}

#[test]
fn render_status_flags_warn_gate() {
    let snapshot = json!({
        "posture": {"leak_gate": "warn", "leak_gate_active": false},
        "counts": {"tokens_unresolved": 0},
    });
    let text = render_status(&snapshot, false);
    assert!(text.contains("warn only"), "{text}");
    assert!(text.contains("not set (localhost only)"), "{text}");
}

#[test]
fn render_status_shows_live_dictionary_reloads() {
    let snapshot = json!({
        "posture": {"dictionary_terms": 4, "mapping_records": 0},
        "counts": {"dictionary_reloads": 2, "tokens_unresolved": 0},
    });
    let text = render_status(&snapshot, false);
    assert!(text.contains("4 terms"), "{text}");
    assert!(text.contains("2 live reloads"), "{text}");
}

#[test]
fn render_status_flags_unmasked_paths() {
    let shipped = json!({
        "posture": {
            "passthrough_allowlist": ["/v1/models"],
            "passthrough_widened": false,
        },
        "counts": {"tokens_unresolved": 0},
    });
    let text = render_status(&shipped, false);
    assert!(text.contains("unmasked paths"), "{text}");
    assert!(text.contains("/v1/models"), "{text}");
    assert!(text.contains("(default)"), "{text}");

    // widened: the extra paths are named and the lamp turns amber
    let widened = json!({
        "posture": {
            "passthrough_allowlist": ["/v1/models", "/v1/embeddings"],
            "passthrough_widened": true,
        },
        "counts": {"passthrough_forwards": 3, "tokens_unresolved": 0},
    });
    let text = render_status(&widened, false);
    assert!(text.contains("/v1/embeddings"), "{text}");
    assert!(text.contains("forwarded without masking"), "{text}");
    assert!(text.contains("unmasked forwards"), "{text}");
}

#[test]
fn render_status_colorizes_on_request() {
    let snapshot = json!({
        "posture": {"leak_gate": "block", "leak_gate_active": true},
        "counts": {},
    });
    let text = render_status(&snapshot, true);
    assert!(text.contains('\u{1b}'), "expected ANSI colors");
}

#[test]
fn render_check_counts_entities() {
    let dictionary = UserDictionary::from_terms([
        ("山田太郎".to_string(), EntityType::Person),
        ("090-1234-5678".to_string(), EntityType::Phone),
    ]);
    let result = detect("山田太郎さんと090-1234-5678の件", Some(&dictionary), None);
    let text = render_check("", &result, false);
    assert!(text.contains("2 entities"), "{text}");
    assert!(text.contains("人名 1") && text.contains("電話 1"), "{text}");
    assert!(text.contains("⟦token⟧"), "{text}");
}

#[test]
fn render_check_handles_an_empty_result() {
    let result = detect("特に何もありません", None, None);
    let text = render_check("", &result, false);
    assert!(text.contains("nothing found"), "{text}");
}

#[test]
fn render_session_truncates_cells_and_names_request_scope() {
    let long = "東京都千代田区丸の内一丁目一番一号のとても長い住所";
    let snapshot = json!({
        "session_scope": "global",
        "capacity": 256,
        "remaining": 255,
        "records": 1,
        "total_occurrences": 2,
        "entries": [{
            "kind": "address",
            "token": "⟦住所9⟧",
            "occurrences": 2,
            "value_sha256_prefix": "abcdef01",
            "value": long,
        }],
    });
    let text = render_session(&snapshot, false, true, false);
    assert!(text.contains("id pool 255/256 left"), "{text}");
    assert!(text.contains('…'), "{text}");
    assert!(!text.contains(long), "{text}");
    let full = render_session(&snapshot, true, true, false);
    assert!(full.contains(long), "{full}");

    // Values stay hashed unless asked; the prefix is stable and prefixed.
    let hashed = render_session(&snapshot, false, false, false);
    assert!(hashed.contains("sha256:abcdef01"), "{hashed}");
    assert!(!hashed.contains("東京都"), "{hashed}");

    // Request scope has no table to read: say so instead of showing zeros.
    let request = render_session(&json!({"session_scope": "request"}), false, false, false);
    assert!(request.contains("nothing persists"), "{request}");
}

#[test]
fn binary_check_masks_from_the_argument() {
    let output = binary()
        .args(["check", "--no-color", "山田太郎さんと090-1234-5678の件"])
        .output()
        .expect("cannot run mask");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(stdout.contains('⟦'), "stdout: {stdout}");
    assert!(!stdout.contains("090-1234-5678"), "stdout: {stdout}");
    assert!(stderr.contains("2 entities"), "stderr: {stderr}");
}

#[test]
fn binary_check_masks_what_the_detectors_could_not_vouch_for() {
    // A key-shaped string is not something any detector claims. It leaves as a
    // pseudonym, and the counts still name it, so the report says the net was
    // used instead of pretending the detector caught it.
    let output = binary()
        .args([
            "check",
            "--no-color",
            "--json",
            "api_key=ghp_A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvWx",
        ])
        .output()
        .expect("cannot run mask");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(!stdout.contains("ghp_A1b2"), "stdout: {stdout}");
    assert!(stdout.contains("⟦秘密"), "stdout: {stdout}");
    let counts: serde_json::Value = serde_json::from_str(stderr.trim()).expect("one json line");
    assert_eq!(counts["suspicions"], 1, "{stderr}");
    assert_eq!(counts["by_type"]["secret"], 1, "{stderr}");
}

#[test]
fn binary_check_explain_names_the_rule_without_changing_the_output() {
    let output = binary()
        .args([
            "check",
            "--no-color",
            "--explain",
            "山田太郎さんに確認。佐藤花子も来る。",
        ])
        .output()
        .expect("cannot run mask");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    // Detection output is the same masked text; --explain adds stderr only.
    assert!(stdout.contains('⟦'), "stdout: {stdout}");
    assert!(!stdout.contains("山田太郎"), "stdout: {stdout}");
    assert!(stderr.contains("[explain]"), "stderr: {stderr}");
    assert!(
        stderr.contains("family+given name + honorific"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("family+given name"), "stderr: {stderr}");
    assert!(stderr.contains("ner"), "stderr: {stderr}");
}

#[test]
fn binary_check_omits_explain_by_default() {
    let output = binary()
        .args(["check", "--no-color", "山田太郎さん"])
        .output()
        .expect("cannot run mask");
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(!stderr.contains("[explain]"), "stderr: {stderr}");
}

#[test]
fn binary_check_explain_is_the_opt_in_for_raw_values() {
    let plain = binary()
        .args(["check", "--no-color", "山田太郎さん"])
        .output()
        .expect("cannot run mask");
    let plain_stderr = String::from_utf8_lossy(&plain.stderr).to_string();
    assert!(!plain_stderr.contains("山田太郎"), "{plain_stderr}");

    let explained = binary()
        .args(["check", "--no-color", "--explain", "山田太郎さん"])
        .output()
        .expect("cannot run mask");
    assert!(explained.status.success());
    let stdout = String::from_utf8_lossy(&explained.stdout).to_string();
    let stderr = String::from_utf8_lossy(&explained.stderr).to_string();
    // stdout stays the masked, pipeable text
    assert!(stdout.contains('⟦'), "{stdout}");
    assert!(!stdout.contains("山田太郎"), "{stdout}");
    // the raw value is stderr-only and only with --explain
    assert!(stderr.contains("explain"), "{stderr}");
    assert!(stderr.contains("山田太郎"), "{stderr}");
}

#[test]
fn binary_check_reads_stdin() {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = binary()
        .args(["check", "--no-color"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot run mask");
    {
        let stdin = child.stdin.as_mut().expect("stdin");
        stdin
            .write_all("taro.yamada@example.co.jp までご連絡ください".as_bytes())
            .expect("write");
    }
    let output = child.wait_with_output().expect("wait");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(!stdout.contains("taro.yamada@example.co.jp"), "{stdout}");
    assert!(stdout.contains('⟦'), "{stdout}");
}

#[test]
fn binary_check_exits_zero_even_when_pii_is_found() {
    // detection is the tool working, not failing
    let output = binary()
        .args(["check", "--no-color", "03-1234-5678"])
        .output()
        .expect("cannot run mask");
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn binary_reports_a_missing_config_file() {
    let output = binary()
        .args(["--config", "/nonexistent/mask.toml", "check", "hi"])
        .output()
        .expect("cannot run mask");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(stderr.contains("config file not found"), "{stderr}");
}

#[test]
fn binary_help_lists_every_entrance() {
    let output = binary().arg("--help").output().expect("cannot run mask");
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    for command in [
        "check", "audit", "chat", "status", "session", "serve", "dict",
    ] {
        assert!(stdout.contains(command), "missing {command} in {stdout}");
    }
}

// --- the binary against a live gateway ---------------------------------------

mod live {
    use crate::common;
    use mask::gateway::config::GatewayConfig;

    fn config() -> GatewayConfig {
        GatewayConfig {
            dictionary_path: Some(common::dict_file(&[("山田太郎", "person")])),
            ..common::base_config()
        }
    }

    #[tokio::test]
    async fn status_panel_and_json_read_a_live_gateway() {
        let h = common::start_with(config(), common::MockKind::Echo).await;
        let binary = env!("CARGO_BIN_EXE_mask");
        let empty = common::temp_file("empty.toml", "");
        let empty = empty.to_str().unwrap();

        let output = tokio::process::Command::new(binary)
            .args(["--no-color", "--config", empty, "status", "--url"])
            .arg(&h.base_url)
            .output()
            .await
            .expect("cannot run mask");
        // the empty config has no gateway token: exercises the anonymous path
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(output.status.success(), "{stdout}");
        assert!(stdout.contains("leak gate"), "{stdout}");
        assert!(stdout.contains("fail-closed"), "{stdout}");
        // The admin channel is part of the panel: an agent-written gateway
        // (no terminal) must be visibly closed, not silently so.
        assert!(stdout.contains("admin channel"), "{stdout}");
        assert!(
            !stdout.contains('\u{1b}'),
            "--no-color must strip ANSI: {stdout}"
        );

        let output = tokio::process::Command::new(binary)
            .args(["--config", empty, "status", "--url"])
            .arg(&h.base_url)
            .arg("--json")
            .output()
            .await
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let snapshot: serde_json::Value = serde_json::from_str(&stdout).expect("json snapshot");
        assert_eq!(snapshot["posture"]["leak_gate"], "block");
        assert!(snapshot["counts"]["requests_total"].is_u64());
    }

    #[tokio::test]
    async fn chat_round_trips_through_the_gateway() {
        let h = common::start_with(config(), common::MockKind::Echo).await;
        let empty = common::temp_file("empty.toml", "");
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_mask"))
            .args([
                "--no-color",
                "--config",
                empty.to_str().unwrap(),
                "chat",
                "--url",
            ])
            .arg(&h.base_url)
            .arg("山田太郎さんに折返し電話してください")
            .output()
            .await
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(output.status.success(), "{stdout}{stderr}");
        // the human sees the real name back
        assert!(stdout.contains("山田太郎"), "{stdout}");
        assert!(!stdout.contains('⟦'), "{stdout}");
        // and the footer reports the per-request indicators
        assert!(stderr.contains("masked 1 / restored 1"), "{stderr}");
        // the model only ever saw the token
        assert!(h.upstream.sent_raw().contains('⟦'));
        assert!(!h.upstream.sent_raw().contains("山田太郎"));
    }

    #[tokio::test]
    async fn session_reads_the_live_mapping_table() {
        let mut gateway = config();
        gateway.gateway_token = "client-token".to_string();
        gateway.admin_require_human = true;
        gateway.admin_human_token = Some("operator-token".to_string());
        let h = common::start_with(gateway, common::MockKind::Echo).await;
        // populate the session through the proxy
        let response = h
            .post_json_auth(
                "/v1/chat/completions",
                serde_json::json!({
                    "model": "m",
                    "messages": [{"role": "user", "content": "山田太郎さんに連絡"}],
                }),
                "client-token",
            )
            .await;
        assert_eq!(response.status(), 200);

        // The CLI needs the gateway token for the admin gate; the operator
        // token comes from the flag (the terminal is not scriptable).
        let toml = common::temp_file("session.toml", "[gateway]\ntoken = \"client-token\"\n");
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_mask"))
            .args([
                "--no-color",
                "--config",
                toml.to_str().unwrap(),
                "session",
                "--url",
            ])
            .arg(&h.base_url)
            .args(["--admin-token", "operator-token"])
            .output()
            .await
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(output.status.success(), "{stdout}{stderr}");
        assert!(stdout.contains("mask session"), "{stdout}{stderr}");
        assert!(stdout.contains("人名") && stdout.contains('⟦'), "{stdout}");
        assert!(stdout.contains("sha256:"), "{stdout}");
        assert!(stdout.contains("id pool"), "{stdout}");
        assert!(!stdout.contains("山田太郎"), "{stdout}");

        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_mask"))
            .args(["--config", toml.to_str().unwrap(), "session", "--url"])
            .arg(&h.base_url)
            .args(["--admin-token", "operator-token", "--json"])
            .output()
            .await
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let snapshot: serde_json::Value = serde_json::from_str(&stdout).expect("json");
        assert_eq!(snapshot["entries"][0]["kind"], "person");
        assert!(snapshot["entries"][0].get("value").is_none(), "{stdout}");

        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_mask"))
            .args([
                "--no-color",
                "--config",
                toml.to_str().unwrap(),
                "session",
                "--url",
            ])
            .arg(&h.base_url)
            .args(["--admin-token", "operator-token", "--values"])
            .output()
            .await
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(output.status.success(), "{stdout}");
        assert!(stdout.contains("山田太郎"), "{stdout}");
    }

    #[tokio::test]
    async fn status_reports_an_unreachable_gateway() {
        let empty = common::temp_file("empty.toml", "");
        let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_mask"))
            .args([
                "--no-color",
                "--config",
                empty.to_str().unwrap(),
                "status",
                "--url",
                "http://127.0.0.1:1",
                "--timeout",
                "0.3",
            ])
            .output()
            .await
            .expect("cannot run mask");
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stderr.contains("unreachable"), "{stderr}");
    }
}

#[test]
fn serve_refuses_a_shell_that_belongs_to_an_agent() {
    let output = binary()
        .env("CLAUDECODE", "1")
        .args(["serve"])
        .output()
        .expect("cannot run mask");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(stderr.contains("belongs to an AI agent"), "{stderr}");
    assert!(stderr.contains("--allow-agent-host"), "{stderr}");
}

#[test]
fn serve_starts_under_an_explicit_agent_override() {
    // An override is a decision, not an accident: CLAUDECODE=1 plus
    // --allow-agent-host must start the gateway.
    let mut child = binary()
        .env("CLAUDECODE", "1")
        .args(["serve", "--port", "0", "--allow-agent-host"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("cannot run mask");
    std::thread::sleep(std::time::Duration::from_millis(700));
    let still_running = child.try_wait().expect("wait").is_none();
    let _ = child.kill();
    let _ = child.wait();
    assert!(still_running, "serve exited instead of starting");
}

#[test]
fn serve_starts_when_no_agent_owns_the_shell() {
    // Under an agent (this test may itself run inside one) the ancestry walk
    // finds the agent and the gateway must refuse; on a plain shell it starts.
    // Either outcome is correct — what must not happen is the guard firing on a
    // clean shell.
    if mask::gateway::guard::agent_origin().is_some() {
        return;
    }
    let mut child = binary()
        .args(["serve", "--port", "0"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("cannot run mask");
    std::thread::sleep(std::time::Duration::from_millis(700));
    let still_running = child.try_wait().expect("wait").is_none();
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        still_running,
        "serve exited on a shell with no agent marker"
    );
}

// --- quick mask: `mask FILE` / `mask 'text'` / `mask < file` -----------------
//
// The point of the no-subcommand path is that it changes nothing about the
// existing one: same detector, same stdout/stderr split, same exit status for
// "PII was found" (0 — detection is the tool working). What it adds is a file
// writer, and a writer that never touches its input.

mod quick {
    use std::path::Path;
    use std::process::Command;

    use mask::cli::{looks_like_a_path, masked_path, resolve_quick_input, QuickFlags, QuickInput};

    fn binary() -> Command {
        Command::new(env!("CARGO_BIN_EXE_mask"))
    }

    fn run(dir: &Path, args: &[&str]) -> std::process::Output {
        binary()
            .current_dir(dir)
            .args(args)
            .output()
            .expect("cannot run mask")
    }

    #[test]
    fn masked_path_keeps_the_extension_and_never_the_original() {
        use std::path::PathBuf;

        assert_eq!(
            masked_path(Path::new("notes.md")),
            PathBuf::from("notes_masked.md")
        );
        assert_eq!(
            masked_path(Path::new("dir/notes.md")),
            PathBuf::from("dir/notes_masked.md")
        );
        assert_eq!(
            masked_path(Path::new("README")),
            PathBuf::from("README_masked")
        );
        // A dotfile's stem is its name: `.env` must not become `masked.env`.
        assert_eq!(masked_path(Path::new(".env")), PathBuf::from(".env_masked"));
    }

    #[test]
    fn resolve_quick_input_distinguishes_files_text_and_stdin() {
        let dir = crate::common::temp_dir("quick-resolve");
        let file = dir.join("notes.md");
        std::fs::write(&file, "x").expect("write");
        let plain = QuickFlags::default();

        assert_eq!(
            resolve_quick_input(&[file.display().to_string()], &plain).expect("resolves"),
            QuickInput::Files(vec![file.clone()])
        );
        // A single argument that names no file is text, and says so.
        assert_eq!(
            resolve_quick_input(&["090-1234-5678".to_string()], &plain).expect("resolves"),
            QuickInput::Text {
                text: "090-1234-5678".to_string(),
                missing_path: true,
            }
        );
        assert_eq!(
            resolve_quick_input(&[], &plain).expect("resolves"),
            QuickInput::Stdin
        );
        assert_eq!(
            resolve_quick_input(&["-".to_string()], &plain).expect("resolves"),
            QuickInput::Stdin
        );
        // A path plus a non-path, and a directory: refused rather than guessed.
        assert!(resolve_quick_input(
            &[file.display().to_string(), "not a path".to_string()],
            &plain
        )
        .is_err());
        assert!(resolve_quick_input(&[dir.display().to_string()], &plain).is_err());
    }

    #[test]
    fn text_flag_overrides_the_file_lookup() {
        let dir = crate::common::temp_dir("quick-text-flag");
        let file = dir.join("notes.md");
        std::fs::write(&file, "x").expect("write");
        let flags = QuickFlags {
            text: true,
            ..QuickFlags::default()
        };
        // `--text` says "this is the string, even though a file has that name".
        assert_eq!(
            resolve_quick_input(&[file.display().to_string()], &flags).expect("resolves"),
            QuickInput::Text {
                text: file.display().to_string(),
                missing_path: false,
            }
        );
        assert!(resolve_quick_input(&[], &flags).is_err());
        // Two arguments become one text, which is what quoting would have done.
        assert_eq!(
            resolve_quick_input(&["山田".to_string(), "太郎".to_string()], &flags)
                .expect("resolves"),
            QuickInput::Text {
                text: "山田 太郎".to_string(),
                missing_path: false,
            }
        );
    }

    #[test]
    fn only_a_path_shaped_argument_earns_the_missing_file_note() {
        // The note is for the typo'd path; a sentence is not a mistake.
        assert!(looks_like_a_path("notes.md"));
        assert!(looks_like_a_path("./notes"));
        assert!(looks_like_a_path("dir/notes"));
        assert!(looks_like_a_path("~/.config/x"));
        assert!(!looks_like_a_path("090-1234-5678 まで"));
        assert!(!looks_like_a_path("鈴木一郎様へ"));
        // A version number is not a file name.
        assert!(!looks_like_a_path("1.5"));
    }

    #[test]
    fn quick_mask_reports_a_path_that_does_not_exist() {
        // The one guess in this path: masking the literal name must not look
        // like masking that file.
        let dir = crate::common::temp_dir("quick-typo");
        let output = run(&dir, &["--no-color", "note.md"]);
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stdout.contains("note.md"), "stdout: {stdout}");
        assert!(stderr.contains("no such file"), "stderr: {stderr}");
        assert!(stderr.contains("--text"), "stderr: {stderr}");
        assert!(!dir.join("note_masked.md").exists());

        // A sentence that names no file is masked without a note.
        let sentence = run(&dir, &["--no-color", "090-1234-5678 まで"]);
        assert_eq!(sentence.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&sentence.stderr).to_string();
        assert!(!stderr.contains("no such file"), "stderr: {stderr}");
    }

    #[test]
    fn file_only_flags_are_refused_for_text_and_stdin() {
        let dir = crate::common::temp_dir("quick-bad-flags");
        for args in [
            vec!["--no-color", "--force", "090-1234-5678"],
            vec!["--no-color", "--stdout", "090-1234-5678"],
        ] {
            let output = run(&dir, &args);
            assert_eq!(output.status.code(), Some(2), "{args:?}");
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            assert!(stderr.contains("files only"), "stderr: {stderr}");
        }
    }

    #[test]
    fn strict_exits_one_on_a_likely_miss() {
        // `use_ner = false` makes the lexicon miss a name, which is the case
        // `--strict` exists for: a docs CI can gate on it, exactly like
        // `mask audit --strict`.
        let config = crate::common::temp_file("quick-strict.toml", "[mask]\nuse_ner = false\n");
        let dir = crate::common::temp_dir("quick-strict");

        let lenient = binary()
            .current_dir(&dir)
            .args(["--no-color", "--config"])
            .arg(&config)
            .arg("鈴木一郎様へ")
            .output()
            .expect("cannot run mask");
        assert_eq!(lenient.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&lenient.stderr).to_string();
        assert!(stderr.contains("suspicious      1"), "stderr: {stderr}");

        let strict = binary()
            .current_dir(&dir)
            .args(["--no-color", "--strict", "--config"])
            .arg(&config)
            .arg("鈴木一郎様へ")
            .output()
            .expect("cannot run mask");
        assert_eq!(strict.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&strict.stderr).to_string();
        assert!(stderr.contains("--strict"), "stderr: {stderr}");
    }

    #[test]
    fn quick_mask_writes_a_masked_file_and_leaves_the_original_alone() {
        let dir = crate::common::temp_dir("quick-file");
        let original = dir.join("notes.md");
        let text = "山田太郎さんへ。電話090-1234-5678。\n";
        std::fs::write(&original, text).expect("write");

        let output = run(&dir, &["--no-color", "notes.md"]);
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        // The masked text goes to the file, so stdout stays empty and pipeable.
        assert!(stdout.is_empty(), "stdout: {stdout}");

        let masked = std::fs::read_to_string(dir.join("notes_masked.md")).expect("masked file");
        assert!(masked.contains('⟦'), "{masked}");
        assert!(!masked.contains("山田太郎"), "{masked}");
        assert!(!masked.contains("090-1234-5678"), "{masked}");
        // …and the original is byte-for-byte what it was.
        assert_eq!(std::fs::read_to_string(&original).expect("original"), text);
        // Counts on stderr, and the one-way property named.
        assert!(stderr.contains('2'), "stderr: {stderr}");
        assert!(stderr.contains("one-way"), "stderr: {stderr}");
        assert!(!stderr.contains("山田太郎"), "stderr: {stderr}");
    }

    #[test]
    fn quick_mask_refuses_to_overwrite_without_force() {
        let dir = crate::common::temp_dir("quick-refuse");
        std::fs::write(dir.join("notes.md"), "電話090-1234-5678\n").expect("write");
        std::fs::write(dir.join("notes_masked.md"), "stale\n").expect("write");

        let output = run(&dir, &["--no-color", "notes.md"]);
        assert_eq!(output.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stderr.contains("already exists"), "stderr: {stderr}");
        assert!(stderr.contains("--force"), "stderr: {stderr}");
        assert_eq!(
            std::fs::read_to_string(dir.join("notes_masked.md")).expect("stale file"),
            "stale\n"
        );

        // The flag reaches quick mask after the file name too, which is the
        // order people type.
        let forced = run(&dir, &["--no-color", "notes.md", "--force"]);
        assert_eq!(forced.status.code(), Some(0));
        let masked = std::fs::read_to_string(dir.join("notes_masked.md")).expect("masked file");
        assert!(masked.contains('⟦'), "{masked}");
    }

    /// The masked file is committed through the same atomic helper
    /// `mask restore -o` uses (exclusive random temp, mode on the handle, rename
    /// as the commit point): a file left at that name with a loose mode must be
    /// replaced owner-only, not inherited from.
    #[cfg(unix)]
    #[test]
    fn a_masked_file_is_committed_owner_only_over_a_loose_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::common::temp_dir("quick-mode");
        std::fs::write(dir.join("notes.md"), "電話090-1234-5678\n").expect("write");
        let target = dir.join("notes_masked.md");
        std::fs::write(&target, "stale\n").expect("write");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o666)).expect("chmod");

        let output = run(&dir, &["--no-color", "notes.md", "--force"]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mode = std::fs::metadata(&target)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the masked file is owner-only");
        // Committed by rename, so no temp entry survives next to it.
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .expect("read_dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "no temp file left behind: {leftovers:?}"
        );
    }

    #[test]
    fn quick_mask_prints_the_masked_text_with_stdout() {
        let dir = crate::common::temp_dir("quick-stdout");
        std::fs::write(dir.join("notes.md"), "電話090-1234-5678\n").expect("write");

        let output = run(&dir, &["--no-color", "--stdout", "notes.md"]);
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stdout.contains('⟦'), "stdout: {stdout}");
        assert!(!stdout.contains("090-1234-5678"), "stdout: {stdout}");
        assert!(!dir.join("notes_masked.md").exists());
        assert!(stderr.contains("stdout"), "stderr: {stderr}");
    }

    #[test]
    fn quick_mask_masks_a_string_like_check() {
        let dir = crate::common::temp_dir("quick-string");
        let output = run(&dir, &["--no-color", "090-1234-5678 まで"]);
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stdout.contains('⟦'), "stdout: {stdout}");
        assert!(!stdout.contains("090-1234-5678"), "stdout: {stdout}");
        assert!(stderr.contains("quick mask"), "stderr: {stderr}");
        assert!(stderr.contains("one-way"), "stderr: {stderr}");
    }

    #[test]
    fn quick_mask_reads_stdin() {
        use std::io::Write;
        use std::process::Stdio;

        let dir = crate::common::temp_dir("quick-stdin");
        let mut child = binary()
            .current_dir(&dir)
            .args(["--no-color", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot run mask");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all("taro.yamada@example.co.jp まで\n".as_bytes())
            .expect("write");
        let output = child.wait_with_output().expect("wait");
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stdout.contains('⟦'), "stdout: {stdout}");
        assert!(!stdout.contains("taro.yamada@example.co.jp"), "{stdout}");
        assert!(stderr.contains("stdin → stdout"), "stderr: {stderr}");
    }

    #[test]
    fn a_subcommand_name_wins_and_a_path_still_reaches_file_mode() {
        let dir = crate::common::temp_dir("quick-shadow");
        std::fs::write(dir.join("check"), "電話090-1234-5678\n").expect("write");

        // `./check` is a path, not the `check` command: file mode.
        let as_file = run(&dir, &["--no-color", "./check"]);
        assert_eq!(as_file.status.code(), Some(0));
        let masked = std::fs::read_to_string(dir.join("check_masked")).expect("masked file");
        assert!(masked.contains('⟦'), "{masked}");

        // `mask check '…'` is still the dry run, and writes nothing.
        let subcommand = run(&dir, &["--no-color", "check", "090-1234-5678"]);
        assert_eq!(subcommand.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&subcommand.stdout).to_string();
        assert!(stdout.contains('⟦'), "stdout: {stdout}");
        assert!(!dir.join("check_check_masked").exists());
    }

    #[test]
    fn quick_mask_with_no_input_explains_itself() {
        use std::process::Stdio;

        let dir = crate::common::temp_dir("quick-empty");
        let output = binary()
            .current_dir(&dir)
            .arg("--no-color")
            .stdin(Stdio::null())
            .output()
            .expect("cannot run mask");
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stderr.contains("nothing to mask"), "stderr: {stderr}");
    }
}

// --- setup -------------------------------------------------------------------
//
// Every path is a temporary directory: `mask setup` writes the file that holds
// the upstream key, and a test must never be able to reach the operator's own.
// The agent override is how the existing `serve` tests run under a harness too.

mod setup {
    use std::path::{Path, PathBuf};

    use mask::cli::{check_upstream_url, classify_key, KeySource};

    fn binary() -> std::process::Command {
        std::process::Command::new(env!("CARGO_BIN_EXE_mask"))
    }

    fn config_path(dir: &Path) -> PathBuf {
        dir.join("cfg").join("mask.toml")
    }

    /// Run `mask setup` (or `setup --check`) against a temp config directory.
    ///
    /// `--no-prompt` is always passed: a test run under an interactive shell has
    /// a `/dev/tty`, and prompting there would block on a human who is not
    /// typing. The prompt itself is pinned by the terminal helpers' contract,
    /// not by a test that would hang.
    fn setup(dir: &Path, extra: &[&str]) -> std::process::Output {
        binary()
            .args(["--no-color", "--config"])
            .arg(config_path(dir))
            .arg("setup")
            .arg("--no-prompt")
            .args(extra)
            .env("XDG_CONFIG_HOME", dir.join("xdg"))
            .env_remove("MASK_CONFIG")
            .env_remove("MASK_SERVER_HOST")
            .env_remove("MASK_SERVER_PORT")
            .output()
            .expect("cannot run mask")
    }

    fn stderr_of(output: &std::process::Output) -> String {
        String::from_utf8_lossy(&output.stderr).to_string()
    }

    fn stdout_of(output: &std::process::Output) -> String {
        String::from_utf8_lossy(&output.stdout).to_string()
    }

    #[test]
    fn setup_writes_a_config_that_checks_out() {
        let dir = crate::common::temp_dir("setup-write");
        let output = setup(&dir, &["--allow-agent-host"]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "stderr: {}",
            stderr_of(&output)
        );
        let path = config_path(&dir);
        let text = std::fs::read_to_string(&path).expect("config");
        assert!(text.contains("token = \""), "{text}");
        assert!(text.contains("leak_gate = \"block\""), "{text}");
        assert!(text.contains("agent_host_guard = true"), "{text}");
        // Compare the parsed value, not the file text: the written file escapes
        // the separator, so a substring match against `display()` only holds
        // where the separator is not escaped.
        let parsed: toml::Value = toml::from_str(&text).expect("the config is TOML");
        let dictionary = parsed
            .get("mask")
            .and_then(|mask| mask.get("dictionary"))
            .and_then(|value| value.as_str())
            .expect("mask.dictionary");
        assert_eq!(
            Path::new(dictionary),
            dir.join("cfg").join("dictionary.tsv").as_path(),
            "{text}"
        );
        // The dictionary next to it is created.
        assert!(dir.join("cfg").join("dictionary.tsv").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "the config holds the key and must be owner-only"
            );
        }

        // The panel is the result (stdout); the next steps are stderr.
        let stdout = stdout_of(&output);
        assert!(stdout.contains("config"), "{stdout}");
        assert!(stdout.contains("client token"), "{stdout}");
        assert!(stderr_of(&output).contains("start the gateway"));
        // The "it works" line: a demonstration on the fixed sample, so the
        // operator sees masking work before starting anything.
        assert!(stdout.contains("masking"), "{stdout}");
        assert!(stdout.contains("works —"), "{stdout}");
        assert!(stdout.contains('⟦'), "{stdout}");

        // A fresh scaffold has no upstream key yet: the doctor says so, once.
        let check = setup(&dir, &["--check"]);
        assert_eq!(check.status.code(), Some(1), "{}", stdout_of(&check));
        let checked = stdout_of(&check);
        assert!(checked.contains("upstream key"), "{checked}");
        assert!(checked.contains("not set"), "{checked}");
        assert!(checked.contains("1 thing to fix"), "{checked}");
        // The doctor proves masking too, rather than only reading settings.
        assert!(checked.contains("masking"), "{checked}");
        assert!(checked.contains("works —"), "{checked}");

        // What the operator does next: paste the key in their editor.
        let patched = text.replace("api_key = \"\"", "api_key = \"sk-not-a-real-key\"");
        std::fs::write(&path, patched).expect("write");
        let check = setup(&dir, &["--check"]);
        assert_eq!(check.status.code(), Some(0), "{}", stdout_of(&check));
        assert!(stdout_of(&check).contains("nothing to fix"), "{check:?}");
        // …and the value itself never appears in the report.
        assert!(!stdout_of(&check).contains("sk-not-a-real-key"));
    }

    #[test]
    fn setup_refuses_to_overwrite_without_force() {
        let dir = crate::common::temp_dir("setup-refuse");
        assert_eq!(setup(&dir, &["--allow-agent-host"]).status.code(), Some(0));
        let before = std::fs::read_to_string(config_path(&dir)).expect("config");

        let again = setup(&dir, &["--allow-agent-host"]);
        assert_eq!(again.status.code(), Some(1));
        let stderr = stderr_of(&again);
        assert!(stderr.contains("already exists"), "stderr: {stderr}");
        assert!(stderr.contains("--force"), "stderr: {stderr}");
        assert_eq!(
            std::fs::read_to_string(config_path(&dir)).expect("config"),
            before
        );
    }

    #[test]
    fn setup_force_keeps_the_upstream_key_and_the_client_token() {
        let dir = crate::common::temp_dir("setup-force");
        assert_eq!(setup(&dir, &["--allow-agent-host"]).status.code(), Some(0));
        let text = std::fs::read_to_string(config_path(&dir)).expect("config");
        let token_line = text
            .lines()
            .find(|line| line.trim_start().starts_with("token = "))
            .expect("token line")
            .to_string();
        std::fs::write(
            config_path(&dir),
            text.replace("api_key = \"\"", "api_key = \"sk-keep-me\""),
        )
        .expect("write");

        let forced = setup(&dir, &["--allow-agent-host", "--force"]);
        assert_eq!(forced.status.code(), Some(0), "{}", stderr_of(&forced));
        let after = std::fs::read_to_string(config_path(&dir)).expect("config");
        // Regenerating must not cost the operator the key or the token they
        // already handed to clients.
        assert!(after.contains("api_key = \"sk-keep-me\""), "{after}");
        assert!(after.contains(&token_line), "{after}");
    }

    #[test]
    fn setup_print_env_keeps_stdout_pipeable() {
        let dir = crate::common::temp_dir("setup-print-env");
        let output = setup(&dir, &["--allow-agent-host", "--print-env"]);
        assert_eq!(output.status.code(), Some(0));
        let stdout = stdout_of(&output);
        for line in stdout.lines().filter(|line| !line.is_empty()) {
            assert!(line.starts_with("export "), "stdout line: {line}");
        }
        assert!(
            stdout.contains("export ANTHROPIC_BASE_URL=http://127.0.0.1:8080"),
            "{stdout}"
        );
        assert!(
            stdout.contains("export OPENAI_BASE_URL=http://127.0.0.1:8080/v1"),
            "{stdout}"
        );
        // The panel went to stderr, so `>> ~/.profile` is safe.
        assert!(stderr_of(&output).contains("config"));
    }

    #[test]
    fn setup_print_env_also_answers_for_an_existing_config() {
        // The common case is not a fresh scaffold: the config is already there
        // and the operator needs the export lines again. That must not require
        // --force, and must not rewrite anything.
        let dir = crate::common::temp_dir("setup-print-env-existing");
        assert_eq!(setup(&dir, &["--allow-agent-host"]).status.code(), Some(0));
        let before = std::fs::read_to_string(config_path(&dir)).expect("config");

        let output = setup(&dir, &["--allow-agent-host", "--print-env"]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr_of(&output));
        let stdout = stdout_of(&output);
        assert!(
            stdout.contains("export ANTHROPIC_BASE_URL=http://127.0.0.1:8080"),
            "{stdout}"
        );
        // The token comes out of the file, so the line is usable as-is.
        let token = before
            .lines()
            .find_map(|line| line.trim_start().strip_prefix("token = "))
            .map(|value| value.trim().trim_matches('"').to_string())
            .expect("token line");
        assert!(
            stdout.contains(&format!("export OPENAI_API_KEY={token}")),
            "{stdout}"
        );
        // Nothing written, and the panel stayed off stdout.
        assert_eq!(
            std::fs::read_to_string(config_path(&dir)).expect("config"),
            before
        );
        assert!(stderr_of(&output).contains("left untouched"));
    }

    #[test]
    fn a_typed_key_is_used_and_a_blank_one_keeps_or_leaves() {
        // The whole decision about the key, without a terminal in it.
        assert_eq!(
            classify_key("  sk-typed  ", "sk-kept"),
            ("sk-typed".to_string(), KeySource::Prompted)
        );
        assert_eq!(
            classify_key("", "sk-kept"),
            ("sk-kept".to_string(), KeySource::Kept)
        );
        assert_eq!(classify_key("   ", ""), (String::new(), KeySource::Empty));
    }

    #[test]
    fn upstream_urls_are_checked_by_shape() {
        assert!(check_upstream_url("https://api.example.com/v1").is_ok());
        assert!(check_upstream_url("http://127.0.0.1:8080/v1").is_ok());
        assert!(check_upstream_url("ftp://example.com").is_err());
        assert!(check_upstream_url("api.example.com/v1").is_err());
        assert!(check_upstream_url("").is_err());
    }

    #[test]
    fn setup_check_and_print_env_are_exclusive() {
        // Two queries with different output shapes: clap refuses the pair
        // instead of one silently winning.
        let dir = crate::common::temp_dir("setup-exclusive");
        let output = setup(&dir, &["--check", "--print-env"]);
        assert_eq!(output.status.code(), Some(2));
        let stderr = stderr_of(&output);
        assert!(
            stderr.contains("cannot be used with") || stderr.contains("--check"),
            "stderr: {stderr}"
        );
    }

    #[test]
    fn setup_check_reports_a_missing_config() {
        let dir = crate::common::temp_dir("setup-missing");
        let output = binary()
            .current_dir(&dir)
            .args(["--no-color", "setup", "--check"])
            .env("XDG_CONFIG_HOME", dir.join("xdg"))
            .env_remove("MASK_CONFIG")
            .output()
            .expect("cannot run mask");
        assert_eq!(output.status.code(), Some(1));
        let stderr = stderr_of(&output);
        assert!(stderr.contains("no config found"), "stderr: {stderr}");
        assert!(stderr.contains("mask setup"), "stderr: {stderr}");
    }

    #[test]
    fn setup_rejects_an_upstream_url_that_is_not_http() {
        let dir = crate::common::temp_dir("setup-bad-url");
        let output = setup(
            &dir,
            &["--allow-agent-host", "--upstream", "ftp://example.com"],
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(
            stderr_of(&output).contains("http://"),
            "{}",
            stderr_of(&output)
        );
        assert!(
            !config_path(&dir).exists(),
            "nothing should have been written"
        );
    }
}

// --- update ------------------------------------------------------------------

mod update {
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{Arc, Mutex};

    use mask::cli::{
        is_behind, render_setup_check, render_update, version_from_output, CheckLine, PathEntry,
    };

    fn binary() -> Command {
        Command::new(env!("CARGO_BIN_EXE_mask"))
    }

    /// `mask update` must never be routed through a proxy on this machine: the
    /// stand-in below is a loopback socket.
    fn no_proxy(mut command: &mut Command) -> &mut Command {
        for name in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            command = command.env_remove(name);
        }
        command
    }

    /// One-shot crates.io stand-in. Answers the documented JSON shape and
    /// records the User-Agent, because crates.io's policy asks for a named
    /// client and a missing one is the kind of thing that starts a blocklist.
    fn crates_io(max_version: &'static str) -> (String, Arc<Mutex<Option<String>>>) {
        use std::io::{BufRead, BufReader, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let seen = Arc::new(Mutex::new(None));
        let record = Arc::clone(&seen);
        std::thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut user_agent = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.trim().eq_ignore_ascii_case("user-agent") {
                        user_agent = Some(value.trim().to_string());
                    }
                }
            }
            *record.lock().expect("lock") = user_agent;
            let body = format!(
                "{{\"crate\":{{\"id\":\"mask-gateway\",\"max_version\":\"{max_version}\"}}}}"
            );
            let mut stream = stream;
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
        });
        (format!("http://{address}/api/v1/crates/mask-gateway"), seen)
    }

    #[test]
    fn versions_are_parsed_and_compared_numerically() {
        assert_eq!(
            version_from_output("mask 1.0.1\n"),
            Some("1.0.1".to_string())
        );
        assert_eq!(version_from_output("v1.0.0"), Some("1.0.0".to_string()));
        assert_eq!(version_from_output("not a version"), None);
        assert!(is_behind("1.0.1", "1.0.2"));
        assert!(!is_behind("1.0.1", "1.0.1"));
        assert!(!is_behind("1.0.2", "1.0.1"));
        // String order would call 1.10.0 the older one.
        assert!(!is_behind("1.10.0", "1.9.3"));
        assert!(is_behind("1.9.3", "1.10.0"));
    }

    #[test]
    fn the_panel_flags_a_shadowing_copy() {
        let shadowed = vec![
            PathEntry {
                path: PathBuf::from("/home/u/.local/bin/mask"),
                version: Some("1.0.0".to_string()),
                current: false,
            },
            PathEntry {
                path: PathBuf::from("/home/u/.cargo/bin/mask"),
                version: Some("1.0.1".to_string()),
                current: true,
            },
        ];
        let text = render_update("1.0.1", Some("1.0.1"), None, &shadowed, false, false);
        assert!(
            text.contains("first match, not the binary you are running"),
            "{text}"
        );
        assert!(text.contains("stale copy wins"), "{text}");
        assert!(text.contains("up to date"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");

        let clean = render_update("1.0.1", Some("1.0.1"), None, &shadowed[1..], false, false);
        assert!(!clean.contains("stale copy"), "{clean}");
        assert!(clean.contains("(this binary)"), "{clean}");

        let offline = render_update("1.0.1", None, None, &shadowed, true, false);
        assert!(offline.contains("not queried (--offline)"), "{offline}");

        let failed = render_update("1.0.1", None, Some("dns failure"), &shadowed, false, false);
        assert!(failed.contains("could not be queried"), "{failed}");
        assert!(failed.contains("dns failure"), "{failed}");
    }

    #[test]
    fn the_doctor_names_the_problem_and_counts_it() {
        let lines = [
            CheckLine {
                label: "upstream key",
                ok: false,
                detail: "not set".to_string(),
            },
            CheckLine {
                label: "dictionary",
                ok: true,
                detail: "1 term, 0 skipped".to_string(),
            },
        ];
        let text = render_setup_check(Path::new("/tmp/config/mask.toml"), &lines, false);
        assert!(text.contains("1 thing to fix"), "{text}");
        assert!(text.contains("upstream key"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
    }

    #[test]
    fn offline_reports_the_path_and_says_the_api_was_not_asked() {
        let output = no_proxy(binary().args(["--no-color", "update", "--offline"]))
            .env("PATH", "")
            .output()
            .expect("cannot run mask");
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(stdout.contains("not queried (--offline)"), "{stdout}");
        assert!(stdout.contains("no `mask` on PATH"), "{stdout}");
    }

    #[test]
    fn json_reports_the_published_version_and_names_the_client() {
        let (url, seen) = crates_io("99.0.0");
        let output = no_proxy(binary().args(["--no-color", "update", "--json"]))
            .env("PATH", "")
            .env("MASK_UPDATE_URL", &url)
            .output()
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let payload: serde_json::Value = serde_json::from_str(&stdout).expect(&stdout);
        assert_eq!(payload["installed"], env!("CARGO_PKG_VERSION"));
        assert_eq!(payload["latest"], "99.0.0");
        assert_eq!(payload["up_to_date"], false);
        assert_eq!(payload["offline"], false);
        // Something to do for a script: a newer version is not a success.
        assert_eq!(output.status.code(), Some(1));
        let user_agent = seen
            .lock()
            .expect("lock")
            .clone()
            .expect("a User-Agent was sent");
        assert!(
            user_agent.contains("mask/"),
            "crates.io asks for a named client: {user_agent}"
        );
    }

    #[test]
    fn json_says_up_to_date_when_nothing_newer_is_published() {
        let (url, _) = crates_io(env!("CARGO_PKG_VERSION"));
        let output = no_proxy(binary().args(["--no-color", "update", "--json"]))
            .env("PATH", "")
            .env("MASK_UPDATE_URL", &url)
            .output()
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let payload: serde_json::Value = serde_json::from_str(&stdout).expect(&stdout);
        assert_eq!(payload["up_to_date"], true);
        assert_eq!(output.status.code(), Some(0));
    }

    #[test]
    fn an_unreachable_api_is_never_reported_as_up_to_date() {
        let output = no_proxy(binary().args(["--no-color", "update", "--json", "--timeout", "1"]))
            .env("PATH", "")
            .env(
                "MASK_UPDATE_URL",
                "http://127.0.0.1:1/api/v1/crates/mask-gateway",
            )
            .output()
            .expect("cannot run mask");
        assert_eq!(output.status.code(), Some(1));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let payload: serde_json::Value = serde_json::from_str(&stdout).expect(&stdout);
        assert!(payload["latest"].is_null(), "{stdout}");
        assert!(
            payload["up_to_date"].is_null(),
            "unknown is not \"up to date\": {stdout}"
        );
        assert!(
            payload["query_error"]
                .as_str()
                .is_some_and(|e| !e.is_empty()),
            "{stdout}"
        );
    }
}
