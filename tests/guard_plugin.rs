//! mask-guard: the halt/deny contract of the plugin's hook script.
//!
//! The script is a shell contract (JSON in, a structured-response object out),
//! so these tests drive it the way Vibe does and assert the decisions. Nothing
//! here needs a live gateway: `mask check --json` is offline by design.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("harness")
        .join("mask-guard")
        .join("scripts")
        .join("mask-guard.py")
}

fn python_available() -> bool {
    Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Run the guard with a payload. `data` is a fresh PLUGIN_DATA directory per
/// test, so markers cannot leak between cases.
fn run(payload: Value, data: &Path, policy: Option<&str>) -> std::process::Output {
    if let Some(policy) = policy {
        std::fs::write(data.join("policy.toml"), policy).unwrap();
    }
    let mut child = Command::new("python3")
        .arg(script())
        .env(
            "PLUGIN_ROOT",
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("harness")
                .join("mask-guard"),
        )
        .env("PLUGIN_DATA", data)
        .env("MASK_GUARD_MASK_BIN", env!("CARGO_BIN_EXE_mask"))
        .env_remove("MASK_CONFIG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns");
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(serde_json::to_string(&payload).unwrap().as_bytes())
            .unwrap();
    }
    child.wait_with_output().expect("finishes")
}

fn decision(output: &std::process::Output) -> Value {
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().next().unwrap_or_default();
    serde_json::from_str(line).unwrap_or_else(|_| {
        panic!(
            "no JSON decision: {text:?}{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn halt_blocks_a_prompt_carrying_raw_pii() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-halt");
    let output = run(
        json!({
            "hook_event_name": "pre_agent",
            "session_id": "s-halt",
            "prompt": "please call 090-1234-5678",
        }),
        &data,
        None,
    );
    assert!(output.status.success(), "{:?}", output.status);
    let decision = decision(&output);
    assert_eq!(decision["decision"], "deny", "{decision}");
    // The reason names the count, never the value.
    let reason = decision["reason"].as_str().unwrap_or_default();
    assert!(reason.contains("PII"), "{reason}");
    assert!(!reason.contains("090-1234-5678"), "{reason}");
    assert!(!String::from_utf8_lossy(&output.stdout).contains("090-1234-5678"));
}

#[test]
fn deny_replaces_the_prompt_with_masked_text() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-deny");
    let output = run(
        json!({
            "hook_event_name": "pre_agent",
            "session_id": "s-deny",
            "prompt": "please call 090-1234-5678",
        }),
        &data,
        Some("on_violation = \"deny\"\n"),
    );
    assert!(output.status.success(), "{:?}", output.status);
    let decision = decision(&output);
    assert_eq!(decision["decision"], "allow", "{decision}");
    let prompt = decision["hook_specific_output"]["prompt"]
        .as_str()
        .unwrap_or_default();
    assert!(prompt.contains('⟦'), "{prompt}");
    assert!(!prompt.contains("090-1234-5678"), "{prompt}");
    assert!(decision["hook_specific_output"]["additional_context"].is_string());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("090-1234-5678"));
}

#[test]
fn a_clean_prompt_passes_silently() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-clean");
    let output = run(
        json!({
            "hook_event_name": "pre_agent",
            "session_id": "s-clean",
            "prompt": "add a unit test for the parser",
        }),
        &data,
        None,
    );
    assert!(output.status.success(), "{:?}", output.status);
    assert!(
        String::from_utf8_lossy(&output.stdout).trim().is_empty(),
        "{:?}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn mask_commands_are_refused_and_check_is_allowed() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-commands");
    let refused = [
        "mask restore notes.md",
        "mask setup --vault",
        "mask serve",
        "sudo mask restore notes.md",
        "env FOO=1 mask restore notes.md",
        "cd /tmp && mask restore notes.md",
        "mask \"090-1234-5678\"",
        "mask",
    ];
    for command in refused {
        let output = run(
            json!({
                "hook_event_name": "pre_tool",
                "session_id": "s-cmd",
                "tool_name": "file_system.bash",
                "tool_input": { "command": command },
            }),
            &data,
            None,
        );
        assert!(output.status.success(), "{command}: {:?}", output.status);
        let decision = decision(&output);
        assert_eq!(decision["decision"], "deny", "{command}: {decision}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("090-1234-5678"));
    }

    for command in ["mask check '090-1234-5678'", "mask audit docs/"] {
        let output = run(
            json!({
                "hook_event_name": "pre_tool",
                "session_id": "s-cmd",
                "tool_name": "file_system.bash",
                "tool_input": { "command": command },
            }),
            &data,
            None,
        );
        assert!(output.status.success(), "{command}: {:?}", output.status);
        assert!(
            String::from_utf8_lossy(&output.stdout).trim().is_empty(),
            "{command}: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn a_resumed_transcript_is_rescanned_without_naming_values() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let root = common::temp_dir("guard-resume");
    let transcript = root.join("transcript.jsonl");
    std::fs::write(
        &transcript,
        "{\"role\":\"user\",\"content\":\"call 090-1234-5678\"}\n",
    )
    .unwrap();
    let output = run(
        json!({
            "hook_event_name": "session_start",
            "session_id": "s-resume",
            "source": "resume",
            "transcript_path": transcript,
        }),
        &root,
        None,
    );
    assert!(output.status.success(), "{:?}", output.status);
    let decision = decision(&output);
    assert!(decision["system_message"].is_string(), "{decision}");
    assert!(decision["hook_specific_output"]["additional_context"].is_string());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("090-1234-5678"));
}

#[test]
fn a_missing_mask_binary_fails_closed() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-missing");
    let output = Command::new("python3")
        .arg(script())
        .env(
            "PLUGIN_ROOT",
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("harness")
                .join("mask-guard"),
        )
        .env("PLUGIN_DATA", &data)
        .env("MASK_GUARD_MASK_BIN", "/nonexistent/mask")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns")
        .wait_with_output()
        .expect("finishes");
    // A non-zero exit is what `strict = true` escalates: the gated action is
    // denied instead of being waved through by a guard that could not run.
    assert_eq!(output.status.code(), Some(2), "{:?}", output.status);
}
