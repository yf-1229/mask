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
//!   read: the command is re-parented onto init or onto a subreaper such as
//!   `systemd --user`, and a re-parented chain is [`Origin::Unproven`], never
//!   an ordinary human chain.
//! - **Controlling terminal** ([`has_controlling_terminal`]): what an
//!   [`Origin::Unproven`] process is expected to have lost, and what an
//!   ordinary shell command still has. The caller refuses when the chain is
//!   unproven *and* nothing vouches for it — and a terminal never vouches for
//!   a chain that was reset, because a re-parented process keeps whatever
//!   terminal it inherited (see [`terminal_vouches_for`]).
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
/// nothing to read — the command is re-parented onto init or onto a subreaper
/// such as `systemd --user` — and that used to mean "clean".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// An ancestor, or the environment of one, named itself an agent.
    Agent(String),
    /// The chain was walked to init through an unbroken line of true parents,
    /// with nothing agent-like in it and a live login/terminal session still
    /// visible in it (an ancestor holding a controlling terminal whose session
    /// leader is in the chain): an ordinary shell, which is what every human
    /// run looks like.
    Proven,
    /// The chain was cut before an agent could be ruled out: the process was
    /// re-parented onto init or onto a subreaper (a double fork, `setsid -f`),
    /// a parent link cannot be a true fork (the "parent" started after its
    /// child), or a `/proc` entry stopped being readable. Nothing about the
    /// origin is proven, and a surviving terminal — inherited through the
    /// re-parenting — does not vouch for it (see [`terminal_vouches_for`]).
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

/// The mark [`walk`] prefixes to an [`Origin::Unproven`] reason when the
/// ancestry chain was *reset* — re-parented onto init or onto a subreaper, or
/// built on a parent link that cannot be a true fork — as opposed to merely
/// unreadable. The mark is what lets the caller refuse a reset chain even when
/// a controlling terminal survived it.
const CHAIN_RESET_PREFIX: &str = "chain reset: ";

/// Whether an [`Origin::Unproven`] reason describes a chain that was reset by
/// re-parenting rather than one that merely could not be read.
fn chain_was_reset(reason: &str) -> bool {
    reason.starts_with(CHAIN_RESET_PREFIX)
}

/// What the walk reads about one process from `/proc/<pid>/stat`: the command
/// name, the parent, and the fields that say whether the link to that parent
/// is a true fork or an adoption, and whether the chain still shows a live
/// login/terminal session.
#[derive(Clone, Debug)]
struct ProcStat {
    comm: String,
    ppid: u32,
    /// Field 6: the session this process belongs to — the pid of its leader.
    session: u32,
    /// Field 7: the controlling terminal device, 0 when there is none.
    tty_nr: i64,
    /// Field 22: start time, in clock ticks since boot.
    starttime: u64,
}

/// The walk itself, with its two `/proc` readers injected so the three outcomes
/// are testable on a synthetic chain.
///
/// It stops on a positive identification, on a repeated pid, or at init.
/// Reaching init after at least one step used to mean "a human's shell"
/// unconditionally — which is what let an orphaned command through the gate:
/// `setsid -f` re-parents it onto `systemd --user` (a subreaper whose own ppid
/// is 1), and the chain `me -> systemd --user -> init` looks exactly like the
/// human chain that passes through the same subreaper. The difference is in
/// the links and in what the chain still shows: a human chain is an unbroken
/// line of true forks with a live login/terminal session in it, while a
/// re-parented link is an adoption. So the walk now proves a chain only when
/// it reaches init with no parent that started after its child *and* some
/// ancestor still holding a controlling terminal whose session leader is in
/// the chain. Anything else is [`Origin::Unproven`] with [`CHAIN_RESET_PREFIX`]
/// on the reason, so the caller refuses it even when a terminal survived.
///
/// A fixed step budget would let an agent put that many wrapper processes
/// between itself and mask: every wrapper's environment is clean by
/// construction, and a ceiling that runs out would answer exactly like a walk
/// that reached a login shell.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn walk(
    mut stat: impl FnMut(u32) -> Option<ProcStat>,
    mut marker: impl FnMut(u32) -> Option<&'static str>,
    me: u32,
) -> Origin {
    let mut pid = me;
    let mut chain: Vec<u32> = Vec::new();
    let mut steps = 0usize;
    // The pid of an ancestor that still holds a controlling terminal whose
    // session leader is in the chain — the mark of a live login/terminal
    // session above us. Our own terminal never counts: a re-parented process
    // inherits its terminal, so it says nothing about who started it.
    let mut terminal_session: Option<u32> = None;
    // The (pid, start time) of the process we stepped from, so the next read
    // can check that the parent truly started before its child.
    let mut child: Option<(u32, u64)> = None;
    loop {
        if steps > ANCESTRY_CEILING {
            return Origin::Unproven(format!(
                "the ancestry walk passed {ANCESTRY_CEILING} processes without reaching init"
            ));
        }
        steps += 1;
        let Some(info) = stat(pid) else {
            // A `/proc` entry that is gone or unreadable is not evidence of a
            // human: it is the absence of evidence.
            return Origin::Unproven(format!(
                "process {pid} in this shell's ancestry could not be read"
            ));
        };
        chain.push(pid);
        if AGENT_PROCESS_NAMES
            .iter()
            .any(|name| info.comm.eq_ignore_ascii_case(name))
        {
            return Origin::Agent(format!("parent process {:?}", info.comm));
        }
        if pid != me {
            if let Some(marker) = marker(pid) {
                return Origin::Agent(format!("{marker} in the environment of pid {pid}"));
            }
        }
        // A true parent started before its child — it had to exist to fork it.
        // A "parent" that started after the child that names it was adopted by
        // re-parenting (or is a reused pid), so the chain was reset.
        if let Some((child_pid, child_started)) = child {
            if info.starttime > child_started {
                return Origin::Unproven(format!(
                    "{CHAIN_RESET_PREFIX}process {pid} started after the child {child_pid} that names it as parent — the chain was re-parented"
                ));
            }
        }
        if pid != me
            && info.tty_nr != 0
            && terminal_session.is_none()
            && chain.contains(&info.session)
        {
            // An ancestor holds a controlling terminal and the leader of that
            // terminal's session is in the chain: the chain passes through a
            // live login/terminal session, which is what a human's shell looks
            // like. In an unbroken chain the leader is read eventually (every
            // session member descends from it and shares its terminal), so
            // collecting the evidence here or at the leader is equivalent; in
            // a re-parented chain the leader is gone from the chain, and an
            // inherited terminal is not evidence.
            terminal_session = Some(pid);
        }
        if chain.contains(&info.ppid) {
            return Origin::Unproven("the ancestry chain repeats itself".into());
        }
        if info.ppid <= 1 {
            // Our own parent is init: this process was re-parented (a double
            // fork, or `setsid -f`), so whatever started it is no longer in the
            // chain.
            if pid == me {
                return Origin::Unproven(format!(
                    "{CHAIN_RESET_PREFIX}this process was re-parented to init, so its ancestry says nothing"
                ));
            }
            // The chain reaches init through this ancestor. That is the ordinary
            // human shape only when the walk up to here stayed on true parent
            // links and still shows a live terminal session. A chain that
            // reaches init through an ancestor whose own parent is init — a
            // subreaper such as `systemd --user` — with no terminal session in
            // it was re-parented onto that subreaper, and says nothing about
            // who started the process.
            return match terminal_session {
                Some(_) => Origin::Proven,
                None => Origin::Unproven(format!(
                    "{CHAIN_RESET_PREFIX}the chain reaches init through {:?} (pid {pid}), whose own parent is init, and no ancestor in the chain holds a terminal session — the chain was re-parented",
                    info.comm
                )),
            };
        }
        child = Some((pid, info.starttime));
        pid = info.ppid;
    }
}

/// Whether this process still has a controlling terminal.
///
/// The companion signal to [`Origin::Unproven`]: a human's shell command has
/// one, and dropping it (`setsid`, a daemon-style fork) is what an agent reaches
/// for when it wants the walk to see nothing. It vouches only for a chain that
/// was merely unreadable — see [`terminal_vouches_for`], because a re-parented
/// process keeps the terminal it inherited.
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

/// Whether a controlling terminal may vouch for an [`Origin::Unproven`] origin
/// with this reason.
///
/// A terminal vouches only for a chain that was merely unreadable. A chain
/// that was reset keeps whatever terminal the process inherited — a plain
/// double fork preserves it — and an inherited terminal says nothing about who
/// started the process, so it vouches for nothing.
pub fn terminal_vouches_for(reason: &str) -> bool {
    has_controlling_terminal() && !chain_was_reset(reason)
}

/// `comm`, `ppid` and the re-parenting evidence fields for a pid, from
/// `/proc/<pid>/stat`.
#[cfg(target_os = "linux")]
fn proc_stat(pid: u32) -> Option<ProcStat> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `comm` is parenthesised and may itself contain spaces or parentheses, so
    // parse from the last ')' rather than splitting on whitespace.
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat.get(open + 1..close)?.to_string();
    let rest = stat.get(close + 1..)?;
    // The words after `comm` start at field 3 (state): ppid is field 4,
    // session field 6, tty_nr field 7, and starttime field 22.
    let fields: Vec<&str> = rest.split_whitespace().collect();
    Some(ProcStat {
        comm,
        ppid: fields.get(1)?.parse().ok()?,
        session: fields.get(3)?.parse().ok()?,
        tty_nr: fields.get(4)?.parse().ok()?,
        starttime: fields.get(19)?.parse().ok()?,
    })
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
         Its ancestry does not reach back to a shell through an unbroken chain,\n\
         which is what a detached process looks like — and a terminal that\n\
         survived the detachment was inherited, not earned, so it vouches for\n\
         nothing. The vault holds the only way back to the real values, and the\n\
         dictionary holds your registered terms. Run it from your own terminal,\n\
         or pass --allow-agent-host if this really is a human's detached run."
    )
}

/// Operator-facing refusal text when an agent runs a command that opens the
/// vault. `action` is the command's own phrasing, so the refusal names the
/// command the reader actually ran.
pub fn agent_host_refusal_for(action: &str, marker: &str) -> String {
    format!(
        "refusing to {action}: this shell belongs to an AI agent ({marker}).\n\
         This is an operator action: it touches the vault (the only way back to the\n\
         real values), writes your config, or edits your dictionary. Run it from\n\
         your own terminal, or pass --allow-agent-host if this really is meant to\n\
         run under an agent."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic `/proc/<pid>/stat` read for the walk tests. `starttime`
    /// decreases as the chain goes up: a true parent started before its child.
    fn proc(comm: &str, ppid: u32, session: u32, tty_nr: i64, starttime: u64) -> ProcStat {
        ProcStat {
            comm: comm.to_string(),
            ppid,
            session,
            tty_nr,
            starttime,
        }
    }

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
            100 => Some(proc("mask", 90, 100, 0, 300)),
            90 => Some(proc("sh", 80, 90, 0, 200)),
            80 => Some(proc("claude", 70, 80, 0, 100)),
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
            100 => Some(proc("mask", 90, 100, 0, 300)),
            _ => Some(proc("systemd", 1, pid, 0, 100)),
        };
        assert_eq!(
            walk(chain, |pid| (pid == 90).then_some("VIBE_SESSION"), 100),
            Origin::Agent("VIBE_SESSION in the environment of pid 90".into())
        );
    }

    #[test]
    fn an_agent_name_in_a_reset_chain_is_still_named() {
        // The command-name and marker checks keep their precedence over the
        // re-parenting logic: a chain that was reset *through* an agent
        // process names the agent. me(100) -> claude(90, ppid 1) -> init
        let chain = |pid: u32| match pid {
            100 => Some(proc("mask", 90, 100, 0, 300)),
            90 => Some(proc("claude", 1, 90, 0, 100)),
            _ => None,
        };
        assert_eq!(
            walk(chain, |_| None, 100),
            Origin::Agent("parent process \"claude\"".into())
        );
    }

    #[test]
    fn a_human_chain_reaches_init_and_is_proven() {
        // Control: me(100) -> fish(90, holds the terminal and leads its
        // session) -> tmux(80, no terminal) -> systemd --user(70, own ppid is
        // 1) -> init. The chain reaches init through a subreaper exactly like
        // the re-parented attack chain — what proves it is the live terminal
        // session still visible in it.
        let chain = |pid: u32| match pid {
            100 => Some(proc("mask", 90, 90, 34816, 400)),
            90 => Some(proc("fish", 80, 90, 34816, 300)),
            80 => Some(proc("tmux", 70, 80, 0, 200)),
            70 => Some(proc("systemd", 1, 70, 0, 100)),
            _ => None,
        };
        assert_eq!(walk(chain, |_| None, 100), Origin::Proven);
    }

    #[test]
    fn a_terminal_whose_session_leader_is_up_the_chain_still_passes() {
        // Control: the ancestor holding the terminal need not be the session
        // leader itself — an interactive subshell holds the same terminal as
        // the login shell that leads the session, and the leader is in the
        // chain. me(100) -> sh(90) -> bash(80, leader) -> systemd --user(70,
        // ppid 1) -> init
        let chain = |pid: u32| match pid {
            100 => Some(proc("mask", 90, 80, 34816, 400)),
            90 => Some(proc("sh", 80, 80, 34816, 300)),
            80 => Some(proc("bash", 70, 80, 34816, 200)),
            70 => Some(proc("systemd", 1, 70, 0, 100)),
            _ => None,
        };
        assert_eq!(walk(chain, |_| None, 100), Origin::Proven);
    }

    #[test]
    fn a_chain_reparented_onto_a_subreaper_is_unproven_not_proven() {
        // The run-4 bypass: `setsid -f` orphans the command onto
        // `systemd --user`, a subreaper whose own ppid is 1, and the walk used
        // to read me -> systemd --user -> init as an ordinary human chain
        // (Proven), letting the operator-only command through. Re-parenting
        // evidence is Unproven now, and the reason carries the reset mark so
        // the caller refuses even when a terminal survived.
        // me(100) -> systemd --user(90, ppid 1) -> init
        let chain = |pid: u32| match pid {
            100 => Some(proc("mask", 90, 100, 0, 300)),
            90 => Some(proc("systemd", 1, 90, 0, 100)),
            _ => None,
        };
        let Origin::Unproven(reason) = walk(chain, |_| None, 100) else {
            panic!("a re-parented chain must not be Proven");
        };
        assert!(
            chain_was_reset(&reason),
            "a reset chain must be refused even with a terminal: {reason}"
        );
    }

    #[test]
    fn an_inherited_terminal_does_not_vouch_for_a_reset_chain() {
        // A plain double fork (without `setsid`) keeps the controlling
        // terminal, and the old caller let any terminal vouch for an Unproven
        // origin. Our own terminal never counts as chain evidence, and the
        // reset mark makes the caller refuse anyway.
        // me(100, inherited tty) -> systemd --user(90, ppid 1) -> init
        let chain = |pid: u32| match pid {
            100 => Some(proc("mask", 90, 16929, 34816, 300)),
            90 => Some(proc("systemd", 1, 90, 0, 100)),
            _ => None,
        };
        let Origin::Unproven(reason) = walk(chain, |_| None, 100) else {
            panic!("an inherited terminal must not prove a reset chain");
        };
        assert!(chain_was_reset(&reason), "{reason}");
    }

    #[test]
    fn a_subreaper_holding_an_inherited_terminal_is_not_session_evidence() {
        // A detached helper can keep the operator's terminal, but its session
        // leader is not in the re-parented chain: the terminal was inherited
        // through the re-parenting, so it is not evidence of a human session.
        // me(100) -> sh(90, holds the operator's tty, leader 16929 absent) ->
        // systemd --user(80, ppid 1) -> init
        let chain = |pid: u32| match pid {
            100 => Some(proc("mask", 90, 16929, 34816, 300)),
            90 => Some(proc("sh", 80, 16929, 34816, 200)),
            80 => Some(proc("systemd", 1, 80, 0, 100)),
            _ => None,
        };
        assert!(matches!(walk(chain, |_| None, 100), Origin::Unproven(_)));
    }

    #[test]
    fn a_parent_that_started_after_its_child_is_reparenting_evidence() {
        // No true fork looks like this: the parent had to exist before it
        // could fork the child. A "parent" that started after its child was
        // adopted by re-parenting (or is a reused pid), so the chain was reset.
        // me(100, started at tick 300) -> sh(90, started at tick 400) -> init
        let chain = |pid: u32| match pid {
            100 => Some(proc("mask", 90, 100, 0, 300)),
            90 => Some(proc("sh", 1, 90, 0, 400)),
            _ => None,
        };
        let Origin::Unproven(reason) = walk(chain, |_| None, 100) else {
            panic!("a parent that started after its child must not prove the chain");
        };
        assert!(chain_was_reset(&reason), "{reason}");
    }

    #[test]
    fn a_reparented_process_is_unproven_not_clean() {
        // `setsid -f` (or any double fork): our own parent is already init.
        let chain = |pid: u32| (pid == 100).then(|| proc("mask", 1, 100, 0, 300));
        assert_eq!(
            walk(chain, |_| None, 100),
            Origin::Unproven(format!(
                "{CHAIN_RESET_PREFIX}this process was re-parented to init, so its ancestry says nothing"
            ))
        );
    }

    #[test]
    fn a_deep_wrapper_stack_does_not_hide_the_agent() {
        // Twelve `sh -c` levels around the agent, each started with a clean
        // environment: a fixed step budget answered "clean" here, so the gated
        // command ran. The walk now stops on the agent itself.
        let chain = |pid: u32| {
            if pid == 100 {
                return Some(proc("mask", 99, 100, 0, 100));
            }
            if (80..=99).contains(&pid) {
                return Some(proc("sh", pid - 1, pid, 0, pid as u64));
            }
            Some(proc("claude", 1, pid, 0, pid as u64))
        };
        assert_eq!(
            walk(chain, |_| None, 100),
            Origin::Agent("parent process \"claude\"".into())
        );
    }

    #[test]
    fn a_repeating_chain_is_unproven_not_clean() {
        let chain = |pid: u32| {
            Some(proc(
                "sh",
                if pid == 100 { 90 } else { 100 },
                pid,
                0,
                if pid == 100 { 300 } else { 200 },
            ))
        };
        assert!(matches!(walk(chain, |_| None, 100), Origin::Unproven(_)));
    }

    #[test]
    fn an_unreadable_ancestor_is_unproven_not_clean() {
        let chain = |pid: u32| match pid {
            100 => Some(proc("mask", 90, 100, 0, 300)),
            _ => None,
        };
        let Origin::Unproven(reason) = walk(chain, |_| None, 100) else {
            panic!("an unreadable ancestor must not read as clean");
        };
        // Merely unreadable is not a reset chain: a terminal may still vouch
        // for it (see `terminal_vouches_for`).
        assert!(!chain_was_reset(&reason), "{reason}");
    }

    /// The ancestry walk parses this very process, so it must at least find us:
    /// a non-empty command name, a real parent, and an answer that is not a
    /// silent "clean" when `/proc` cannot be read.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_ancestry_walk_reads_proc_for_this_process() {
        let info = proc_stat(std::process::id()).expect("own stat");
        assert!(!info.comm.is_empty(), "comm should not be empty");
        assert!(info.ppid > 0, "ppid should be a real process");
        assert!(info.starttime > 0, "starttime should be parsed");
    }
}
