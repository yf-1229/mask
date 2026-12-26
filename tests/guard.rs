//! The agent-host guard: the vault and the operator's config belong to a human.
//!
//! What changed in 2.0 is *which* commands it covers — the ones that open the
//! vault or write the config — and what did not change is that an agent's shell
//! is refused rather than quietly trusted.

use std::process::{Command, Stdio};

// Only the Linux-only test below reads the markers; gating the import keeps
// non-Linux targets free of an unused-import warning.
#[cfg(target_os = "linux")]
use mask::guard::AGENT_MARKERS;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mask"))
}

/// An empty config, so these runs never read the machine's own file.
fn isolated_config() -> std::path::PathBuf {
    static CONFIG: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut path = std::env::temp_dir();
            path.push(format!("mask-guard-isolated-{}.toml", std::process::id()));
            std::fs::write(&path, "").expect("write config");
            path
        })
        .clone()
}

/// A shell that belongs to an AI agent, as every harness marks it.
fn agent_shell(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    binary()
        .current_dir(dir)
        .env("VIBE_SESSION", "test-session")
        .env("MASK_CONFIG", isolated_config())
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("cannot run mask")
}

fn temp(name: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("mask-guard-{}-{name}", std::process::id()));
    path
}

#[test]
fn setup_refuses_an_agent_shell_and_writes_nothing() {
    let dir = temp("setup-refusal");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let config = dir.join("mask.toml");

    let output = agent_shell(
        &dir,
        &["--no-color", "--config", config_str(&config), "setup"],
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(stderr.contains("VIBE_SESSION"), "{stderr}");
    assert!(stderr.contains("--allow-agent-host"), "{stderr}");
    assert!(
        !config.exists(),
        "a refused setup must not write the config"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn config_str(path: &std::path::Path) -> &str {
    path.to_str().expect("utf-8 path")
}

#[test]
fn the_vault_commands_refuse_an_agent_shell_before_touching_the_vault() {
    let dir = temp("vault-refusal");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let vault = dir.join("vault");

    for args in [
        vec![
            "--no-color",
            "setup",
            "--vault",
            "--vault-path",
            vault.to_str().expect("path"),
        ],
        vec![
            "--no-color",
            "restore",
            "--vault-path",
            vault.to_str().expect("path"),
        ],
    ] {
        let output = agent_shell(&dir, &args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stderr.contains("VIBE_SESSION"), "{args:?}: {stderr}");
        assert!(stderr.contains("--allow-agent-host"), "{args:?}: {stderr}");
    }
    assert!(
        !vault.exists(),
        "a refused setup must not create a vault directory"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dict_add_refuses_an_agent_shell_and_writes_nothing() {
    // The run-4 finding agent-guard-hard-rules-bypassed-by-variable-indirection:
    // the repository hook was the only control on dictionary writes, and a term
    // flipped to `keep` silently unmasks in every later run. The runtime gate
    // now covers `dict add` like the vault commands.
    let dir = temp("dict-add-refusal");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let config = dir.join("mask.toml");
    std::fs::write(&config, "").expect("write the config");
    let dictionary = dir.join("terms.tsv");

    let output = agent_shell(
        &dir,
        &[
            "--no-color",
            "--config",
            config_str(&config),
            "dict",
            "add",
            "山田太郎",
            "--type",
            "keep",
            "--file",
            dictionary.to_str().expect("path"),
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(stderr.contains("VIBE_SESSION"), "{stderr}");
    assert!(stderr.contains("--allow-agent-host"), "{stderr}");
    assert!(
        !dictionary.exists(),
        "a refused dict add must not write the dictionary"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_override_lets_dict_add_through_and_writes_the_term() {
    // The other half of the dict gate: the refusal must be an agent-host
    // refusal, not a blanket block — the documented override still writes.
    let dir = temp("dict-add-override");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let config = dir.join("mask.toml");
    std::fs::write(&config, "").expect("write the config");
    let dictionary = dir.join("terms.tsv");

    let output = agent_shell(
        &dir,
        &[
            "--no-color",
            "--allow-agent-host",
            "--config",
            config_str(&config),
            "dict",
            "add",
            "山田太郎",
            "--type",
            "person",
            "--file",
            dictionary.to_str().expect("path"),
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::fs::read_to_string(&dictionary).expect("the override writes the term");
    assert!(text.contains("山田太郎\tperson"), "{text}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn export_refuses_an_agent_shell_before_asking_for_the_passphrase() {
    let dir = temp("export-refusal");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("raw")).expect("mkdir");
    std::fs::write(dir.join("raw/notes.txt"), "電話090-1234-5678\n").expect("write");

    let refused = agent_shell(
        &dir,
        &[
            "--no-color",
            "raw",
            "work",
            "--vault-path",
            dir.join("vault").to_str().expect("path"),
        ],
    );
    assert_eq!(refused.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&refused.stderr).to_string();
    assert!(stderr.contains("VIBE_SESSION"), "{stderr}");
    assert!(stderr.contains("--allow-agent-host"), "{stderr}");
    assert!(!dir.join("work").exists(), "nothing was exported");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_override_lets_the_same_command_through() {
    let dir = temp("override");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let config = dir.join("mask.toml");

    let output = agent_shell(
        &dir,
        &[
            "--no-color",
            "--config",
            config_str(&config),
            "setup",
            "--allow-agent-host",
        ],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(config.exists(), "the override writes the config");
    let text = std::fs::read_to_string(&config).expect("config");
    assert!(text.contains("[mask]"), "{text}");
    // The 2.0 scaffold holds no secret: no upstream key, no client token.
    assert!(!text.contains("api_key"), "{text}");
    assert!(!text.contains("token"), "{text}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A guard that stopped firing when the environment changed would be worse than
/// none: `mask setup` under an agent writes the operator's config.
#[test]
fn a_different_marker_is_recognized_too() {
    for marker in ["CLAUDECODE", "CODEX_SANDBOX", "CURSOR_AGENT"] {
        let dir = temp("marker");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let config = dir.join("mask.toml");
        let output = binary()
            .current_dir(&dir)
            .env_remove("VIBE_SESSION")
            .env(marker, "1")
            .args(["--no-color", "--config", config_str(&config), "setup"])
            .stdin(Stdio::null())
            .output()
            .expect("cannot run mask");
        assert_eq!(output.status.code(), Some(1), "{marker}");
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stderr.contains(marker), "{marker}: {stderr}");
        assert!(!config.exists(), "{marker} wrote a config");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The run-4 bypass, end to end: with its marker variables cleared, an agent
/// orphans the command onto the session subreaper — `setsid -f` double-forks
/// and the parent exits, so the command is re-parented onto `systemd --user`
/// (or init) — and the ancestry walk used to read that re-parented chain
/// (`mask -> systemd --user -> init`) as an ordinary human chain and let the
/// operator-only command through. A re-parented chain is unproven now, and a
/// reset chain is refused even when a terminal survives it.
///
/// The orphan outlives the `setsid` parent that spawned it, so its output and
/// exit code go to files and the test waits for them. Everything it touches is
/// synthetic: the config path is in a temp directory.
#[cfg(target_os = "linux")]
#[test]
fn a_detached_command_with_cleared_markers_is_refused() {
    let dir = temp("detached-refusal");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let config = dir.join("mask.toml");
    let output = dir.join("output.txt");
    let code = dir.join("code.txt");

    let script = format!(
        "\"{}\" --no-color --config \"{}\" setup >\"{}\" 2>&1; echo $? >\"{}\"",
        env!("CARGO_BIN_EXE_mask"),
        config.display(),
        output.display(),
        code.display()
    );
    let mut command = Command::new("setsid");
    command
        .arg("-f")
        .arg("sh")
        .arg("-c")
        .arg(&script)
        .current_dir(&dir)
        .env("MASK_CONFIG", isolated_config())
        .stdin(Stdio::null());
    // Clear every marker the way an agent would before detaching.
    for marker in AGENT_MARKERS {
        command.env_remove(marker);
    }
    let mut child = command.spawn().expect("cannot run setsid");
    // The direct child is the `setsid` parent, which exits as soon as it has
    // forked the orphan: waiting for it does not wait for the detached command.
    child.wait().expect("cannot wait for setsid");

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let status = loop {
        if let Ok(text) = std::fs::read_to_string(&code) {
            break text.trim().to_string();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the detached command did not finish"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    };

    let text = std::fs::read_to_string(&output).unwrap_or_default();
    assert_eq!(status, "1", "{text}");
    assert!(text.contains("--allow-agent-host"), "{text}");
    assert!(
        !config.exists(),
        "a refused setup must not write the config"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
