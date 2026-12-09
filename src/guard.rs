//! The agent-host guard: the vault and the operator's config belong to a human.
//!
//! mask 2.0 has no server, so what an agent must not quietly borrow is the
//! *vault*: it holds the re-identification key (`mask restore` produces real
//! values) and the sealed originals. The commands that open it or that write
//! the operator's config — `mask setup`, `mask setup --vault`,
//! `mask <src> <dst>`, `mask restore` — refuse a shell that belongs to an AI
//! agent unless the human says otherwise with `--allow-agent-host`.
//!
//! Two independent reads, because neither is enough alone:
//!
//! - **Environment markers** ([`agent_marker`]): cheap, precise, and what an
//!   agent can clear.
//! - **Process ancestry** ([`agent_ancestry`]): walks the parent chain
//!   (`/proc` on Linux). An agent can rename a variable; it cannot change who
//!   its parent is.
//!
//! Design constraint: nothing here reports a value. A refusal names the marker
//! or the ancestor process, which is what the reader needs to fix it.

/// Environment markers set by an AI agent for the commands it runs.
///
/// Each entry is documented with the tool that sets it. The list is
/// deliberately explicit rather than a heuristic (`*_AGENT=*` would also match
/// an operator's own scripts): a false negative here costs a guard that did not
/// fire, a false positive costs an operator one flag.
pub const AGENT_MARKERS: &[&str] = &[
    // Mistral Vibe: set for every command the agent runs on the host.
    "VIBE_SESSION",
    // Claude Code.
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    // Cursor's agent mode.
    "CURSOR_AGENT",
    // OpenAI Codex CLI sandbox.
    "CODEX_SANDBOX",
    // Gemini CLI.
    "GEMINI_CLI",
    // GitHub Copilot's agent mode.
    "COPILOT_AGENT",
    // OpenCode.
    "OPENCODE_SESSION",
    // Aider.
    "AIDER_SESSION",
];

/// The AI-agent marker visible in the current environment, if any.
pub fn agent_marker() -> Option<&'static str> {
    agent_marker_with(|name| std::env::var(name).ok())
}

/// [`agent_marker`] with an injectable environment lookup, so the detection
/// itself is testable without mutating the process environment.
pub fn agent_marker_with(mut get: impl FnMut(&str) -> Option<String>) -> Option<&'static str> {
    AGENT_MARKERS
        .iter()
        .copied()
        .find(|name| get(name).is_some_and(|value| !value.trim().is_empty()))
}

/// Process names that host an AI agent. Used for the ancestry walk, where the
/// environment cannot be trusted: an agent can `env -u VIBE_SESSION` its own
/// child, but the agent process itself is still its parent — and on Linux that
/// parent's environment and command name are readable from `/proc`.
pub const AGENT_PROCESS_NAMES: &[&str] = &[
    "claude",
    "codex",
    "cursor-agent",
    "opencode",
    "aider",
    "gemini",
    "vibe",
    "copilot",
    "crush",
    "amp",
    "goose",
];

/// How far up the process tree to look. An agent's shell is a child of the
/// agent; two or three generations cover a wrapper such as `sh -c` or `cargo`.
#[cfg(target_os = "linux")] // the walk itself is /proc-based; elsewhere it is dead code
const ANCESTRY_DEPTH: usize = 12;

/// What says an AI agent owns the current shell, if anything.
///
/// Returns a human-readable origin: the marker name, or the ancestor process
/// that named itself an agent. Environment markers are checked first because
/// they are cheap and precise; the ancestry walk is what survives an agent that
/// clears them.
pub fn agent_origin() -> Option<String> {
    if let Some(marker) = agent_marker() {
        return Some(format!("{marker} is set"));
    }
    agent_ancestry()
}

/// Walk the parent chain looking for an agent, by command name and by the
/// environment that process was started with.
///
/// Linux only: `/proc` is what makes it possible without spawning anything.
/// Elsewhere the environment markers in [`agent_marker`] are the whole check,
/// which is why `--allow-agent-host` exists as an explicit escape.
pub fn agent_ancestry() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let me = std::process::id();
        let mut pid = me;
        for _ in 0..ANCESTRY_DEPTH {
            let (comm, ppid) = proc_stat(pid)?;
            if AGENT_PROCESS_NAMES
                .iter()
                .any(|name| comm.eq_ignore_ascii_case(name))
            {
                return Some(format!("parent process {comm:?}"));
            }
            if pid != me {
                if let Some(marker) = proc_environ_marker(pid) {
                    return Some(format!("{marker} in the environment of pid {pid}"));
                }
            }
            if ppid <= 1 || ppid == pid {
                break;
            }
            pid = ppid;
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// `comm` and `ppid` for a pid, from `/proc/<pid>/stat`.
#[cfg(target_os = "linux")]
fn proc_stat(pid: u32) -> Option<(String, u32)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `comm` is parenthesised and may itself contain spaces or parentheses, so
    // parse from the last ')' rather than splitting on whitespace.
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat.get(open + 1..close)?.to_string();
    let rest = stat.get(close + 1..)?;
    let ppid = rest.split_whitespace().nth(1)?.parse().ok()?;
    Some((comm, ppid))
}

/// The first agent marker found in another process's environment.
#[cfg(target_os = "linux")]
fn proc_environ_marker(pid: u32) -> Option<&'static str> {
    let environ = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
    let text = String::from_utf8_lossy(&environ);
    AGENT_MARKERS.iter().copied().find(|name| {
        text.split('\0').any(|entry| match entry.split_once('=') {
            Some((key, value)) => key == *name && !value.trim().is_empty(),
            None => false,
        })
    })
}

/// Operator-facing refusal text when an agent runs a command that opens the
/// vault. `action` is the command's own phrasing, so the refusal names the
/// command the reader actually ran.
pub fn agent_host_refusal_for(action: &str, marker: &str) -> String {
    format!(
        "refusing to {action}: this shell belongs to an AI agent ({marker}).\n\
         This is an operator action: it touches the vault (the only way back to the\n\
         real values) or writes your config. Run it from your own terminal, or pass\n\
         --allow-agent-host if this really is meant to run under an agent."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_the_first_agent_marker_present() {
        let marker = agent_marker_with(|name| match name {
            "CLAUDECODE" => Some("1".to_string()),
            _ => None,
        });
        assert_eq!(marker, Some("CLAUDECODE"));
        assert_eq!(agent_marker_with(|_| None), None);
        // An empty value is not a session: shells leave stray variables behind.
        assert_eq!(agent_marker_with(|_| Some(String::new())), None);
    }

    #[test]
    fn the_refusal_names_the_origin_and_the_override() {
        let text = agent_host_refusal_for("create the vault", "VIBE_SESSION is set");
        assert!(text.contains("create the vault"), "{text}");
        assert!(text.contains("VIBE_SESSION"), "{text}");
        assert!(text.contains("--allow-agent-host"), "{text}");
    }

    /// The ancestry walk parses this very process, so it must at least find us:
    /// a non-empty command name and a real parent.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_ancestry_walk_reads_proc_for_this_process() {
        let (comm, ppid) = proc_stat(std::process::id()).expect("own stat");
        assert!(!comm.is_empty(), "comm should not be empty");
        assert!(ppid > 0, "ppid should be a real process");
    }
}
