//! The agent-host guard: the vault and the operator's config belong to a human.
//!
//! mask 2.0 has no server, so what an agent must not quietly borrow is the
//! *vault*: it holds the re-identification key (`mask restore` produces real
//! values) and the sealed originals. The commands that open it or that write
//! the operator's config — `mask setup`, `mask setup --vault`,
//! `mask <src> <dst>`, `mask restore` — refuse a shell that belongs to an AI
//! agent unless the human says otherwise with the explicit override flag.
//!
//! Three independent reads, because none is enough alone:
//!
//! - **Environment markers** ([`agent_marker`]): cheap, precise, and what an
//!   agent can clear.
//! - **Process ancestry** ([`agent_ancestry`]): walks the parent chain
//!   (`/proc` on Linux). An agent can rename a variable; it cannot change who
//!   its parent is — but it can double-fork so that there is no parent left to
//!   read, which is [`Origin::Unproven`].
//! - **Controlling terminal** ([`has_controlling_terminal`]): what an
//!   [`Origin::Unproven`] process is expected to have lost, and what an
//!   ordinary shell command still has. The caller refuses when the chain is
//!   unproven *and* there is no terminal to vouch for it.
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

/// How far up the process tree to look when the chain never terminates on its
/// own. The walk stops at init or at a repeated pid; this is only a guard
/// against a chain that does neither, far above any wrapper stack, and reaching
/// it is [`Origin::Unproven`] rather than "clean".
const ANCESTRY_CEILING: usize = 4096;

/// What the two reads together say about who owns this shell.
///
/// Three outcomes, not two: "no agent found" and "could not look" are different
/// answers, and collapsing them is what let a detached process walk into the
/// vault. Detaching first (`setsid -f`, or any double fork) leaves the walk with
/// nothing to read — the very first `/proc/<pid>/stat` already shows `ppid = 1`
/// — and that used to mean "clean".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// An ancestor, or the environment of one, named itself an agent.
    Agent(String),
    /// The chain was walked to a login/init ancestor with nothing agent-like in
    /// it: an ordinary shell, which is what every human run looks like.
    Proven,
    /// The chain was cut before an agent could be ruled out: our own parent is
    /// already init (a double fork, or `setsid -f`), or a `/proc` entry stopped
    /// being readable. Nothing about the origin is proven.
    Unproven(String),
}

/// What says an AI agent owns the current shell, if anything.
///
/// Environment markers are checked first because they are cheap and precise;
/// the ancestry walk is what survives an agent that clears them.
pub fn agent_origin() -> Origin {
    if let Some(marker) = agent_marker() {
        return Origin::Agent(format!("{marker} is set"));
    }
    agent_ancestry()
}

/// Walk the parent chain looking for an agent, by command name and by the
/// environment that process was started with.
///
/// Linux only: `/proc` is what makes it possible without spawning anything.
/// Elsewhere the environment markers in [`agent_marker`] are the whole check,
/// which is why the override flag exists as an explicit escape — so the walk
/// reports [`Origin::Proven`] there rather than pretending it looked.
pub fn agent_ancestry() -> Origin {
    #[cfg(target_os = "linux")]
    {
        let me = std::process::id();
        walk(proc_stat, proc_environ_marker, me)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // No `/proc`: this build cannot look, and "could not look" must not be
        // reported as "no agent". The caller then needs a controlling terminal
        // to vouch for the process, which is what a human's shell has and a
        // harness-driven command does not.
        Origin::Unproven("this build has no process-ancestry read (Linux only)".into())
    }
}

/// The walk itself, with its two `/proc` readers injected so the three outcomes
/// are testable on a synthetic chain.
///
/// It stops on a positive identification, on a repeated pid, or at init — and
/// only the last of those, after at least one step, means "a human's shell". A
/// fixed step budget would let an agent put that many wrapper processes between
/// itself and mask: every wrapper's environment is clean by construction, and a
/// ceiling that runs out would answer exactly like a walk that reached a login
/// shell.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn walk(
    mut stat: impl FnMut(u32) -> Option<(String, u32)>,
    mut marker: impl FnMut(u32) -> Option<&'static str>,
    me: u32,
) -> Origin {
    let mut pid = me;
    let mut seen: Vec<u32> = Vec::new();
    let mut steps = 0usize;
    loop {
        if steps > ANCESTRY_CEILING {
            return Origin::Unproven(format!(
                "the ancestry walk passed {ANCESTRY_CEILING} processes without reaching init"
            ));
        }
        steps += 1;
        let Some((comm, ppid)) = stat(pid) else {
            // A `/proc` entry that is gone or unreadable is not evidence of a
            // human: it is the absence of evidence.
            return Origin::Unproven(format!(
                "process {pid} in this shell's ancestry could not be read"
            ));
        };
        if AGENT_PROCESS_NAMES
            .iter()
            .any(|name| comm.eq_ignore_ascii_case(name))
        {
            return Origin::Agent(format!("parent process {comm:?}"));
        }
        if pid != me {
            if let Some(marker) = marker(pid) {
                return Origin::Agent(format!("{marker} in the environment of pid {pid}"));
            }
        }
        if ppid == pid || seen.contains(&ppid) {
            return Origin::Unproven("the ancestry chain repeats itself".into());
        }
        if ppid <= 1 {
            // Our own parent is init: this process was re-parented (a double
            // fork, or `setsid -f`), so whatever started it is no longer in the
            // chain. Reaching init *after* walking is the ordinary human chain
            // (shell -> terminal -> login), which is why this is only suspicious
            // at the first step.
            if pid == me {
                return Origin::Unproven(
                    "this process was re-parented to init, so its ancestry says nothing".into(),
                );
            }
            return Origin::Proven;
        }
        seen.push(pid);
        pid = ppid;
    }
}

/// Whether this process still has a controlling terminal.
///
/// The companion signal to [`Origin::Unproven`]: a human's shell command has
/// one, and dropping it (`setsid`, a daemon-style fork) is what an agent reaches
/// for when it wants the walk to see nothing. Without a terminal and without a
/// proven chain there is nothing to vouch for the caller.
#[cfg(unix)]
pub fn has_controlling_terminal() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok()
}

/// Not a unix: `/dev/tty` is not the test, so nothing is claimed here and the
/// environment markers stay the whole check.
#[cfg(not(unix))]
pub fn has_controlling_terminal() -> bool {
    true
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

/// Operator-facing refusal text when the origin cannot be proven: no agent was
/// named, but nothing vouches for the caller either.
pub fn unproven_host_refusal_for(action: &str, reason: &str) -> String {
    format!(
        "refusing to {action}: who owns this shell cannot be proven ({reason}).\n\
         It has no controlling terminal and its ancestry does not reach back to a\n\
         shell, which is what a detached process looks like — and the vault holds\n\
         the only way back to the real values. Run it from your own terminal, or\n\
         pass --allow-agent-host if this really is a human's detached run."
    )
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

    #[test]
    fn an_unproven_origin_is_refused_on_its_own_terms() {
        let text = unproven_host_refusal_for("open the vault", "re-parented to init");
        assert!(text.contains("open the vault"), "{text}");
        assert!(text.contains("cannot be proven"), "{text}");
        assert!(text.contains("re-parented to init"), "{text}");
        assert!(text.contains("--allow-agent-host"), "{text}");
    }

    #[test]
    fn an_agent_ancestor_is_named() {
        // me(100) -> sh(90) -> claude(80)
        let chain = |pid: u32| match pid {
            100 => Some(("mask".to_string(), 90)),
            90 => Some(("sh".to_string(), 80)),
            80 => Some(("claude".to_string(), 70)),
            _ => None,
        };
        assert_eq!(
            walk(chain, |_| None, 100),
            Origin::Agent("parent process \"claude\"".into())
        );
    }

    #[test]
    fn an_agents_environment_in_the_chain_is_named() {
        let chain = |pid: u32| match pid {
            100 => Some(("mask".to_string(), 90)),
            _ => Some(("systemd".to_string(), 1)),
        };
        assert_eq!(
            walk(chain, |pid| (pid == 90).then_some("VIBE_SESSION"), 100),
            Origin::Agent("VIBE_SESSION in the environment of pid 90".into())
        );
    }

    #[test]
    fn a_human_chain_reaches_init_and_is_proven() {
        // me(100) -> fish(90) -> tmux(80) -> systemd(70) -> init(1)
        let chain = |pid: u32| match pid {
            100 => Some(("mask".to_string(), 90)),
            90 => Some(("fish".to_string(), 80)),
            80 => Some(("tmux".to_string(), 70)),
            70 => Some(("systemd".to_string(), 1)),
            _ => None,
        };
        assert_eq!(walk(chain, |_| None, 100), Origin::Proven);
    }

    #[test]
    fn a_reparented_process_is_unproven_not_clean() {
        // `setsid -f` (or any double fork): our own parent is already init.
        let chain = |pid: u32| (pid == 100).then(|| ("mask".to_string(), 1));
        assert_eq!(
            walk(chain, |_| None, 100),
            Origin::Unproven(
                "this process was re-parented to init, so its ancestry says nothing".into()
            )
        );
    }

    #[test]
    fn a_deep_wrapper_stack_does_not_hide_the_agent() {
        // Twelve `sh -c` levels around the agent, each started with a clean
        // environment: a fixed step budget answered "clean" here, so the gated
        // command ran. The walk now stops on the agent itself.
        let chain = |pid: u32| {
            if pid == 100 {
                return Some(("mask".to_string(), 99));
            }
            if (80..=99).contains(&pid) {
                return Some(("sh".to_string(), pid - 1));
            }
            Some(("claude".to_string(), 1))
        };
        assert_eq!(
            walk(chain, |_| None, 100),
            Origin::Agent("parent process \"claude\"".into())
        );
    }

    #[test]
    fn a_repeating_chain_is_unproven_not_clean() {
        let chain = |pid: u32| Some(("sh".to_string(), if pid == 100 { 90 } else { 100 }));
        assert!(matches!(walk(chain, |_| None, 100), Origin::Unproven(_)));
    }

    #[test]
    fn an_unreadable_ancestor_is_unproven_not_clean() {
        let chain = |pid: u32| match pid {
            100 => Some(("mask".to_string(), 90)),
            _ => None,
        };
        assert!(matches!(walk(chain, |_| None, 100), Origin::Unproven(_)));
    }

    /// The ancestry walk parses this very process, so it must at least find us:
    /// a non-empty command name, a real parent, and an answer that is not a
    /// silent "clean" when `/proc` cannot be read.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_ancestry_walk_reads_proc_for_this_process() {
        let (comm, ppid) = proc_stat(std::process::id()).expect("own stat");
        assert!(!comm.is_empty(), "comm should not be empty");
        assert!(ppid > 0, "ppid should be a real process");
    }
}
