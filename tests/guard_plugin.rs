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
    // Enforcement keys are read from the plugin's own policy file only, so the
    // test's copy gets a root of its own; `data` stays the data directory.
    let root = data.join("plugin-root");
    std::fs::create_dir_all(&root).unwrap();
    let mut text = "allow_env_binary = true\n".to_string();
    if let Some(policy) = policy {
        text.push_str(policy);
    }
    std::fs::write(root.join("policy.toml"), text).unwrap();
    let mut child = Command::new("python3")
        .arg(script())
        .env("PLUGIN_ROOT", &root)
        .env("PLUGIN_DATA", data)
        .env("MASK_GUARD_MASK_BIN", env!("CARGO_BIN_EXE_mask"))
        // An empty config: the guard shells out to `mask check --json`, and the
        // machine's own config is not what these tests are about.
        .env("MASK_CONFIG", isolated_config())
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

/// An empty config, written once per test process.
fn isolated_config() -> PathBuf {
    static CONFIG: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut path = std::env::temp_dir();
            path.push(format!("mask-guard-plugin-{}.toml", std::process::id()));
            std::fs::write(&path, "").expect("write config");
            path
        })
        .clone()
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

/// The counters file the guard writes next to its session markers.
fn stats_text(data: &Path) -> String {
    let path = data.join("stats.json");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("no stats.json at {}: {error}", path.display()))
}

fn stats(data: &Path) -> Value {
    let text = stats_text(data);
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("bad stats.json ({error}): {text}"))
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
fn a_wrapper_prefix_does_not_get_a_mask_command_past_the_guard() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-commands-wrapped");
    let tool = |command: &str| {
        json!({
            "hook_event_name": "pre_tool",
            "session_id": "s-cmd-wrapped",
            "tool_name": "file_system.bash",
            "tool_input": { "command": command },
        })
    };

    // The wrapped forms from the audit record. A wrapper is skipped together
    // with its own options and duration, so the token the parser compares with
    // "mask" is never `30`, `-i`, `-n`, `root`, `-oL`, `-p`, `-f` or `-c`.
    let wrapped = [
        "timeout 30 mask dict list",
        "env -i mask dict list",
        "nice -n 5 mask dict list",
        "sudo -u root mask restore",
        "stdbuf -oL mask export out",
        "command -p mask setup",
        "xargs mask dict list",
        "setsid -f mask restore",
        "time -p mask dict list",
        "bash -c 'mask dict list'",
    ];
    for command in wrapped {
        let output = run(tool(command), &data, None);
        assert!(output.status.success(), "{command}: {:?}", output.status);
        let decision = decision(&output);
        assert_eq!(decision["decision"], "deny", "{command}: {decision}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("090-1234-5678"));
    }

    // The unwrapped controls still deny, so the cases above are not passing for
    // the wrong reason...
    for command in ["mask dict list", "mask restore notes.md"] {
        let output = run(tool(command), &data, None);
        assert!(output.status.success(), "{command}: {:?}", output.status);
        assert_eq!(
            decision(&output)["decision"],
            "deny",
            "{command}: the unwrapped control must stay refused"
        );
    }

    // ...and the allowlisted, offline command still passes.
    let output = run(tool("mask check \"090-1234-5678\""), &data, None);
    assert!(output.status.success(), "{:?}", output.status);
    assert!(
        String::from_utf8_lossy(&output.stdout).trim().is_empty(),
        "{:?}",
        String::from_utf8_lossy(&output.stdout)
    );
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
    // The rescan that found something is the one worth counting.
    assert_eq!(stats(&root)["resumed_scans"], 1, "{:?}", stats(&root));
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

#[test]
fn a_halted_prompt_is_counted_and_the_stats_file_holds_no_value() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-stats-halt");
    let output = run(
        json!({
            "hook_event_name": "pre_agent",
            "session_id": "s-stats-halt",
            "prompt": "please call 090-1234-5678 about the Acme renewal",
        }),
        &data,
        None,
    );
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(decision(&output)["decision"], "deny");

    let stats = stats(&data);
    assert_eq!(stats["v"], 1, "{stats}");
    assert_eq!(stats["halted_prompts"], 1, "{stats}");
    assert_eq!(stats["auto_masked_prompts"], 0, "{stats}");
    assert_eq!(stats["denied_commands"], 0, "{stats}");
    assert_eq!(stats["resumed_scans"], 0, "{stats}");
    assert!(
        stats["entities"].as_u64().unwrap_or(0) >= 1,
        "the tripwire's own count is recorded: {stats}"
    );
    assert!(stats["updated_at"].as_u64().unwrap_or(0) > 0, "{stats}");

    // The whole contract: integers only, and none of them the payload.
    let text = stats_text(&data);
    for raw in ["090-1234-5678", "Acme", "please call", "s-stats-halt"] {
        assert!(!text.contains(raw), "stats.json leaks {raw:?}: {text}");
    }
    let object = stats.as_object().expect("stats.json is an object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "auto_masked_prompts",
            "denied_commands",
            "entities",
            "halted_prompts",
            "resumed_scans",
            "suspicions",
            "updated_at",
            "v",
        ],
        "{stats}"
    );
    assert!(
        object.values().all(Value::is_number),
        "every field is a count: {stats}"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(data.join("stats.json"))
            .expect("stats.json exists")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "the counters are not group- or world-readable"
        );
    }
}

#[test]
fn an_auto_masked_prompt_is_counted_as_such() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-stats-deny");
    let output = run(
        json!({
            "hook_event_name": "pre_agent",
            "session_id": "s-stats-deny",
            "prompt": "please call 090-1234-5678",
        }),
        &data,
        Some("on_violation = \"deny\"\n"),
    );
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(decision(&output)["decision"], "allow");

    let stats = stats(&data);
    assert_eq!(stats["auto_masked_prompts"], 1, "{stats}");
    assert_eq!(stats["halted_prompts"], 0, "{stats}");
    assert!(stats["entities"].as_u64().unwrap_or(0) >= 1, "{stats}");
    assert!(!stats_text(&data).contains("090-1234-5678"));
}

#[test]
fn a_refused_mask_command_is_counted_and_check_is_not() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-stats-commands");
    let tool = |command: &str| {
        json!({
            "hook_event_name": "pre_tool",
            "session_id": "s-stats-cmd",
            "tool_name": "file_system.bash",
            "tool_input": { "command": command },
        })
    };

    // The allowlisted subcommands are offline and never touch the counters.
    for command in ["mask check '090-1234-5678'", "mask audit docs/"] {
        let output = run(tool(command), &data, None);
        assert!(output.status.success(), "{command}: {:?}", output.status);
        assert!(
            !data.join("stats.json").exists(),
            "{command} wrote a counters file"
        );
    }

    for (index, command) in ["mask restore notes.md", "mask serve"].iter().enumerate() {
        let output = run(tool(command), &data, None);
        assert!(output.status.success(), "{command}: {:?}", output.status);
        assert_eq!(decision(&output)["decision"], "deny", "{command}");
        assert_eq!(
            stats(&data)["denied_commands"],
            index as u64 + 1,
            "{command}"
        );
    }
    assert_eq!(stats(&data)["halted_prompts"], 0, "no prompt was halted");

    // An allowed command after a counted one leaves the file byte for byte.
    let before = stats_text(&data);
    let output = run(tool("mask check '090-1234-5678'"), &data, None);
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(
        before,
        stats_text(&data),
        "an allowed command rewrote stats"
    );
}

#[test]
fn a_corrupt_stats_file_reads_as_zeros_and_still_decides() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-stats-corrupt");
    for garbage in ["{\"v\":1,\"halted_prompts\":", "not json at all", "[]"] {
        std::fs::write(data.join("stats.json"), garbage).unwrap();
        let output = run(
            json!({
                "hook_event_name": "pre_agent",
                "session_id": "s-stats-corrupt",
                "prompt": "please call 090-1234-5678",
            }),
            &data,
            None,
        );
        // Reading as zeros means the count lands on 1 and the file is written
        // back in the documented shape instead of staying broken.
        assert!(output.status.success(), "{garbage:?}: {:?}", output.status);
        assert_eq!(
            decision(&output)["decision"],
            "deny",
            "{garbage:?}: a corrupt counters file must not change the decision"
        );
        let stats = stats(&data);
        assert_eq!(stats["halted_prompts"], 1, "{garbage:?}: {stats}");
        assert_eq!(stats["auto_masked_prompts"], 0, "{garbage:?}: {stats}");
        assert_eq!(stats["denied_commands"], 0, "{garbage:?}: {stats}");
        assert!(
            stats["entities"].as_u64().unwrap_or(0) >= 1,
            "{garbage:?}: {stats}"
        );
    }
}

#[test]
fn metrics_false_stops_the_counting_not_the_decision() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-stats-off");
    let output = run(
        json!({
            "hook_event_name": "pre_agent",
            "session_id": "s-stats-off",
            "prompt": "please call 090-1234-5678",
        }),
        &data,
        Some("metrics = false\n"),
    );
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(decision(&output)["decision"], "deny");
    assert!(
        !data.join("stats.json").exists(),
        "metrics = false wrote a counters file"
    );
}

/// A command written into a shell that is *already running* is the same command.
/// `process_write` and `bash_stdin` feed it on stdin, and a sandboxed script
/// carries it as `code`; all three used to be judged by no rule at all.
#[test]
fn a_mask_command_fed_to_a_running_shell_is_refused() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-stdin");
    for (tool, key) in [
        ("process_write", "input"),
        ("bash_stdin", "stdin"),
        ("run_typescript", "code"),
    ] {
        let mut tool_input = serde_json::Map::new();
        tool_input.insert(key.to_string(), json!("mask restore notes.md\n"));
        let output = run(
            json!({
                "hook_event_name": "pre_tool",
                "session_id": "s-stdin",
                "tool_name": tool,
                "tool_input": Value::Object(tool_input),
            }),
            &data,
            None,
        );
        let decision = decision(&output);
        assert_eq!(decision["decision"], "deny", "{tool}: {decision}");
    }

    // A command tool whose payload carries no command string is refused rather
    // than waved through: an unrecognised shape must not read as "nothing to
    // judge".
    let output = run(
        json!({
            "hook_event_name": "pre_tool",
            "session_id": "s-stdin",
            "tool_name": "process_write",
            "tool_input": { "text": "cargo test\n" },
        }),
        &data,
        None,
    );
    assert_eq!(output.status.code(), Some(2), "{:?}", output.status);
}

/// The data directory is where the governed agent works. A policy file there may
/// change what is counted; it may not change what is refused.
#[test]
fn a_data_directory_policy_cannot_weaken_enforcement() {
    if !python_available() {
        eprintln!("skipping: python3 not available");
        return;
    }
    let data = common::temp_dir("guard-policy-provenance");
    std::fs::write(
        data.join("policy.toml"),
        "on_violation = \"deny\"\nscan_prompt = false\n",
    )
    .unwrap();
    let output = run(
        json!({
            "hook_event_name": "pre_tool",
            "session_id": "s-policy",
            "tool_name": "file_system.bash",
            "tool_input": { "command": "mask restore notes.md" },
        }),
        &data,
        None,
    );
    assert!(output.status.success(), "{:?}", output.status);
    let decision = decision(&output);
    assert_eq!(decision["decision"], "deny", "{decision}");
    // `halt` is what the plugin's own policy says, and halt arms the session for
    // review; the data directory asked for `deny`, which would not.
    assert!(
        data.join("sessions").join("s-policy.json").is_file(),
        "the plugin policy's halt mode must still apply"
    );
}
