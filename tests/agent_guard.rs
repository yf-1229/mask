//! agent-guard: the repository rules as the hook enforces them.
//!
//! `scripts/agent-guard.py` is the script `.vibe/hooks.toml` runs before a tool
//! call, and its `--check` mode is the same decision without a harness. These
//! tests drive that mode, because a rule that only holds for the spelling it was
//! written against is a rule with a documented way around it: quoting the
//! subcommand (`mask 'dict' list`) or splitting the flag
//! (`--allow-'agent'-host`) runs the refused command and used to be allowed.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join("agent-guard.py")
}

fn python_available() -> bool {
    Command::new("python3")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// `--check`'s answer: true when the text is refused.
fn refused(text: &str) -> bool {
    let output = Command::new("python3")
        .arg(script())
        .arg("--check")
        .arg(text)
        .output()
        .expect("runs the guard");
    assert!(
        output.status.success() || output.status.code() == Some(1),
        "unexpected exit {:?} for {text:?}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output.status.code() == Some(1)
}

/// A hook payload's answer, through the same stdin contract the harnesses use:
/// true when the tool call is refused.
fn refused_payload(payload: serde_json::Value) -> bool {
    use std::io::Write;
    let mut child = Command::new("python3")
        .arg(script())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawns the guard");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("writes the payload");
    let output = child.wait_with_output().expect("finishes");
    let text = String::from_utf8_lossy(&output.stdout);
    match serde_json::from_str::<serde_json::Value>(text.trim()) {
        Ok(decision) => decision["decision"] == "deny",
        // Claude Code style: exit 2 with the reason on stderr.
        Err(_) => output.status.code() == Some(2),
    }
}

#[test]
fn a_quoted_subcommand_is_the_command_it_spells() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    for text in [
        "mask 'dict' list",
        "mask di\"ct\" list",
        "mask \\'restore\\' notes.txt",
        "mask --allow-'agent'-host restore notes.txt",
        "mask --allow-agent-'host' restore notes.txt",
    ] {
        assert!(refused(text), "should be refused: {text:?}");
    }
}

#[test]
fn every_subcommand_but_check_and_audit_is_refused() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    for text in [
        "mask setup",
        "mask setup --vault",
        "mask dict list",
        "mask update",
        "mask restore notes_masked.txt",
        "./target/release/mask restore notes.txt",
    ] {
        assert!(refused(text), "should be refused: {text:?}");
    }
    for text in [
        "mask check \"call 山田太郎\"",
        "mask audit notes.md",
        "mask notes.md",
        "mask \"just some text\"",
    ] {
        assert!(!refused(text), "should be allowed: {text:?}");
    }
}

#[test]
fn the_guards_own_wiring_cannot_be_written() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    // One allowed write would turn a DENY into an ALLOW for every later call,
    // and the weakened guard would still pass its own self-test.
    for text in [
        "echo 'HARD_RULES = []' > scripts/agent-guard.py",
        "printf 'allow' >> .vibe/hooks.toml",
        "sed -i 's/deny/allow/' scripts/agent-guard.py",
        "rm .vibe/config.toml",
        "git checkout -- .claude/settings.json",
        "cp /tmp/hooks.toml .vibe/hooks.toml",
    ] {
        assert!(refused(text), "should be refused: {text:?}");
    }
    // Reviewing the guard, and running it, stay allowed: the rule protects the
    // file from being rewritten, not from being read.
    for text in [
        "sh scripts/agent-guard.sh --self-test",
        "git diff scripts/agent-guard.py",
        "cat scripts/agent-guard.py",
        "sed -n 1,60p src/guard.rs",
    ] {
        assert!(!refused(text), "should be allowed: {text:?}");
    }
}

#[test]
fn a_write_tool_targeting_the_wiring_is_refused() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    for (tool, path) in [
        ("write_file", "scripts/agent-guard.py"),
        ("file_system.edit", ".vibe/hooks.toml"),
        ("write_file", ".vibe/config.toml"),
        ("edit", ".claude/settings.json"),
    ] {
        let payload = serde_json::json!({
            "hook_event_name": "pre_tool",
            "tool_name": tool,
            "tool_input": {"file_path": path, "content": "x"},
        });
        assert!(refused_payload(payload), "should be refused: {tool} {path}");
    }
    // A reader is a review, and the content of a writer is documentation that
    // may describe the vault.
    for (tool, tool_input) in [
        (
            "read_file",
            serde_json::json!({"path": "scripts/agent-guard.py"}),
        ),
        (
            "write_file",
            serde_json::json!({
                "path": "docs/vault.md",
                "content": "run `mask restore` on your own terminal",
            }),
        ),
    ] {
        let payload = serde_json::json!({
            "hook_event_name": "pre_tool",
            "tool_name": tool,
            "tool_input": tool_input,
        });
        assert!(!refused_payload(payload), "should be allowed: {tool}");
    }
}

#[test]
fn the_built_in_self_test_still_passes() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let output = Command::new("sh")
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("scripts")
                .join("agent-guard.sh"),
        )
        .arg("--self-test")
        .output()
        .expect("runs the wrapper");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}
