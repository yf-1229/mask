//! Shell entrance: the `mask` command.
//!
//! mask 2.0 is a plain CLI tool: sensitive data goes in, data you can use comes
//! out, and the real values stay behind (in the vault, if you asked for a way
//! back).
//!
//! ```text
//! mask setup          # write a config the first time (dictionary, judge)
//! mask setup --vault  # create the vault `mask <src> <dst>` records its table in
//! mask FILE           # quick mask: FILE → FILE_masked, one way
//! mask '...'          # quick mask a string, same contract as `mask check`
//! mask < file         # stdin
//! mask RAW/ WORK/     # cp-shaped export: WORK/ gets masked files only
//! mask check '...'    # dry-run: what would be masked, no network, no LLM
//! mask audit FILE     # dry-run over files, plus likely-miss line numbers
//! mask restore FILE   # resolve the pseudonyms from the vault (a human's terminal)
//! mask dict add ...   # register a term
//! mask update         # is this binary the newest one, and what on PATH wins?
//! ```
//!
//! `mask serve`, `mask chat`, `mask status` and `mask session` are gone with the
//! gateway: there is no relay to run, no upstream to talk to and no process to
//! inspect. Naming one of them says so instead of masking the word.
//!
//! Output discipline: masked/checked text goes to stdout so it can be piped;
//! indicators go to stderr so pipes stay clean; exit status is 0 even when PII
//! is detected (detection is the tool working, not failing). A value that
//! survives masking is the exception: the output gate refuses to write it, and
//! the command exits 1.

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use crate::config::Config;
use crate::detect::dictionary::{
    append_or_update, AddOutcome, ParseReport, TermKind, UserDictionary,
};
use crate::detect::suspect::{scan as scan_suspicions, Suspicion};
use crate::detect::Explanation;
use crate::judge::confirm::{Confirmer, NonInteractive, TerminalConfirmer};
use crate::judge::{Adjudicator, Candidate, Claim, JudgeStats};
use crate::session::Session;
use crate::types::{DetectionResult, EntityType, Source};

// --- ANSI --------------------------------------------------------------------

const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const YELLOW: &str = "\x1b[33m";
const DIM: &str = "\x1b[2m";
const BOLD: &str = "\x1b[1m";
const RESET: &str = "\x1b[0m";

fn type_ja(kind: EntityType) -> &'static str {
    kind.ja_label()
}

fn paint(text: &str, color: &str, colorize: bool) -> String {
    if colorize {
        format!("{color}{text}{RESET}")
    } else {
        text.to_string()
    }
}

/// Indicator lamp: green when the guarantee holds, amber otherwise.
fn light(ok: bool, colorize: bool) -> String {
    paint("●", if ok { GREEN } else { YELLOW }, colorize)
}

// --- command line ------------------------------------------------------------

/// Subcommands that existed in 1.x and are gone with the gateway. Named here so
/// `mask serve` answers "removed" instead of masking the word "serve".
const REMOVED_COMMANDS: &[(&str, &str)] = &[
    (
        "serve",
        "the gateway is gone: mask 2.0 does not proxy an LLM API, so there is no server to start",
    ),
    (
        "server",
        "the gateway is gone: mask 2.0 does not proxy an LLM API, so there is no server to start",
    ),
    (
        "chat",
        "there is no upstream to talk to: mask the text (`mask '...'` or `mask <src> <dst>`) and \
         send it with your own client",
    ),
    (
        "status",
        "there is no running gateway to inspect; the indicator panel went with it",
    ),
    (
        "session",
        "the mapping table lives inside one command; `mask check --explain` shows what a run \
         would mask",
    ),
];

#[derive(Parser, Debug)]
#[command(
    name = "mask",
    version,
    about = "mask — PII pseudonymization: turn sensitive data into data you can use",
    // Quick mask is the fallback: a first token that is not one of the
    // subcommands below becomes `INPUT` (`mask notes.md`, `mask '090-…'`). A
    // token that *is* a subcommand name always wins, so the existing commands
    // keep their meaning; a file called `check` is masked by naming it
    // `./check`, which is not a subcommand.
    after_help = "Quick mask (no subcommand):\n  mask notes.md          # notes_masked.md next to it, one way\n  mask '090-1234-5678'   # masked text on stdout, like `mask check`\n  mask < notes.md        # stdin (a terminal is never read)\n  mask RAW/ WORK/        # cp-shaped export of a masked working copy (needs a vault)"
)]
struct Cli {
    /// path to mask.toml (default: $MASK_CONFIG, else $XDG_CONFIG_HOME/mask/mask.toml; a ./mask.toml in the working directory is refused)
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// disable ANSI colors
    #[arg(long = "no-color", global = true)]
    no_color: bool,

    /// quick mask: overwrite an existing `_masked` file
    #[arg(long)]
    force: bool,

    /// quick mask: print the masked text instead of writing a file
    #[arg(long)]
    stdout: bool,

    /// quick mask: the arguments are text, even if one names an existing file
    #[arg(long)]
    text: bool,

    /// quick mask: exit 1 when a likely detection miss is found
    #[arg(long)]
    strict: bool,

    /// export: copy files this build cannot vouch for verbatim (a recorded choice)
    #[arg(long = "copy-unknown")]
    copy_unknown: bool,

    /// export/restore: run even though this shell belongs to an AI agent
    #[arg(long = "allow-agent-host")]
    allow_agent_host: bool,

    /// export/restore: the vault directory (default: $XDG_CONFIG_HOME/mask/vault)
    #[arg(long = "vault-path", value_name = "DIR")]
    vault_path: Option<PathBuf>,

    /// do not ask about ambiguous candidates: mask them and report (a pipe is
    /// treated this way whether or not the flag is given)
    #[arg(long, short = 'y', visible_alias = "no-interactive", global = true)]
    yes: bool,

    /// print the third-party license notices (IPADIC dictionary, Lindera) and exit
    #[arg(long)]
    licenses: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

/// The license notices of the third-party components the default build embeds
/// or links, printed verbatim by `mask --licenses`. Embedded at compile time
/// (not behind a feature) so `--no-default-features` builds answer too; the
/// file is pinned against line-ending conversion in .gitattributes because its
/// bytes are compile-time input.
const THIRD_PARTY_NOTICES: &str = include_str!("../THIRD_PARTY_NOTICES.md");

#[derive(Subcommand, Debug)]
enum Command {
    /// dry-run mask: show what would be pseudonymized (no network)
    Check {
        /// text to check (or pipe via stdin)
        text: Vec<String>,
        /// print the rule that accepted each span and the raw detected values
        /// to stderr (local opt-in; nothing is ever logged)
        #[arg(long)]
        explain: bool,
        /// replace the human indicator panel on stderr with one JSON line
        /// (counts only, never values) — the contract `mask-guard` parses
        #[arg(long)]
        json: bool,
        /// exit 1 when a likely miss is found (the same gate `mask audit --strict` gives a docs CI)
        #[arg(long)]
        strict: bool,
    },
    /// dry-run over files: mask, then point at likely detection misses
    Audit {
        /// files to audit ('-' reads stdin; default: stdin)
        files: Vec<PathBuf>,
        /// exit 1 when a suspicious span is found (for docs CI)
        #[arg(long)]
        strict: bool,
        /// report only; do not print the masked text
        #[arg(long)]
        no_output: bool,
    },
    /// register a term, list terms, or validate the dictionary file
    Dict {
        #[command(subcommand)]
        action: DictAction,
    },
    /// write a config the first time, or validate the one you have
    Setup {
        /// validate the config as it stands (a doctor); writes nothing
        #[arg(long)]
        check: bool,
        /// overwrite an existing config
        #[arg(long)]
        force: bool,
        /// write the config even though this shell belongs to an AI agent
        #[arg(long = "allow-agent-host")]
        allow_agent_host: bool,
        /// set up the vault that `mask <src> <dst>` records its mapping in
        #[arg(long, conflicts_with = "check")]
        vault: bool,
        /// vault directory (default: $XDG_CONFIG_HOME/mask/vault)
        #[arg(long = "vault-path", value_name = "DIR", requires = "vault")]
        vault_path: Option<PathBuf>,
        /// seal the original files of this directory into the vault (a copy;
        /// nothing is deleted, and the plaintext stays where it is)
        #[arg(long, value_name = "DIR", requires = "vault")]
        import: Option<PathBuf>,
    },
    /// is this binary the newest one, and which `mask` on PATH wins?
    Update {
        /// resolve PATH only; do not ask crates.io (no network)
        #[arg(long)]
        offline: bool,
        /// machine-readable: {"installed", "latest", "up_to_date", ...}
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = 5.0)]
        timeout: f64,
    },
    /// mask every noun and keep the predicate frame
    Structure {
        /// text to structure (or pipe via stdin)
        text: Vec<String>,
        /// measure the configured structurer's recall and exit (numbers only)
        #[arg(long)]
        calibrate: bool,
    },
    /// constitutive mask: replace all content with tokens (language-agnostic, one-way)
    Constitutive {
        /// masking mode: a (UTF-8 text), b (raw bytes), f (structured literals), auto
        #[arg(value_parser = ["a", "b", "f", "auto"])]
        mode: String,
        /// maximum number of distinct tokens (default 65536, at most 1000000)
        #[arg(long, value_name = "N")]
        capacity: Option<u64>,
    },
    /// restore pseudonyms to real values from the vault (a human's terminal)
    Restore {
        /// masked text file ('-' or none: stdin)
        file: Option<PathBuf>,
        /// restore one original sealed in by `mask setup --vault --import DIR`
        #[arg(long, value_name = "PATH")]
        original: Option<String>,
        /// write the restored output here instead of stdout
        #[arg(long, short = 'o', value_name = "FILE")]
        out: Option<PathBuf>,
        /// vault directory (default: $XDG_CONFIG_HOME/mask/vault)
        #[arg(long = "vault-path", value_name = "DIR")]
        vault_path: Option<PathBuf>,
        /// restore even though this shell belongs to an AI agent
        #[arg(long = "allow-agent-host")]
        allow_agent_host: bool,
    },
    /// quick mask: a file, a string, or stdin (no subcommand)
    #[command(external_subcommand)]
    Quick(Vec<String>),
}

pub fn main() -> i32 {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: cannot start runtime: {error}");
            return 1;
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error:#}");
            1
        }
    }
}

async fn run(mut cli: Cli) -> Result<i32> {
    let colorize = !cli.no_color;
    let interactive = !cli.yes;
    // `--licenses` answers a question about the binary, not about a config, so
    // it runs before anything loads one — like `update`, it must work when
    // the config is missing or broken.
    if cli.licenses {
        print!("{THIRD_PARTY_NOTICES}");
        return Ok(0);
    }
    // The quick-mask flags are global, so they also apply to the form with no
    // positional argument at all (`mask --strict < notes.md`).
    let global_flags = QuickFlags {
        force: cli.force,
        stdout: cli.stdout,
        text: cli.text,
        strict: cli.strict,
        copy_unknown: cli.copy_unknown,
        allow_agent_host: cli.allow_agent_host,
        vault_path: cli.vault_path.clone(),
    };
    match cli.command.take() {
        // `setup` runs before a config exists on purpose, so it resolves its
        // own target path instead of asking `Config::load` for one.
        Some(Command::Setup {
            check,
            force,
            allow_agent_host,
            vault,
            vault_path,
            import,
        }) => cmd_setup(
            SetupOptions {
                check,
                force,
                allow_agent_host,
                vault,
                vault_path,
                import,
            },
            cli.config.as_deref(),
            colorize,
        ),
        // Same reasoning: `update` answers a question about the binary, not
        // about a config, and must work when the config is broken.
        Some(Command::Update {
            offline,
            json,
            timeout,
        }) => cmd_update(offline, json, timeout, colorize).await,
        // No subcommand and no positional: stdin, when there is a pipe. A
        // terminal gets the short help instead of a prompt nobody asked for.
        None => {
            if !std::io::stdin().is_terminal() {
                let config = Config::load(cli.config.as_deref())?;
                return cmd_quick_mask(&[], &global_flags, &config, interactive, colorize);
            }
            eprintln!("error: nothing to mask");
            eprintln!();
            eprintln!("  mask FILE…             mask it to FILE_masked, next to the original");
            eprintln!("  mask 'text'             masked text on stdout");
            eprintln!("  mask < file             stdin");
            eprintln!("  mask RAW/ WORK/         masked working copy (needs a vault)");
            eprintln!();
            eprintln!("  mask --help             every command");
            Ok(2)
        }
        // Anything that is not a subcommand name: quick mask. clap hands the
        // whole tail over untouched, flags included, so `mask notes.md --force`
        // (the shape people type) reaches `parse_quick_args`.
        Some(Command::Quick(args)) => {
            let (input, flags) = match parse_quick_args(&args) {
                Ok(parsed) => parsed,
                Err(message) => {
                    eprintln!("error: {message}");
                    return Ok(2);
                }
            };
            let flags = QuickFlags {
                force: flags.force || global_flags.force,
                stdout: flags.stdout || global_flags.stdout,
                text: flags.text || global_flags.text,
                strict: flags.strict || global_flags.strict,
                copy_unknown: flags.copy_unknown || global_flags.copy_unknown,
                allow_agent_host: flags.allow_agent_host || global_flags.allow_agent_host,
                vault_path: flags.vault_path.or(global_flags.vault_path.clone()),
            };
            // A 1.x subcommand name is not something to mask: answering with
            // the removal is the difference between a clear migration and a
            // command that looks like it worked.
            if !flags.text {
                if let Some(argument) = input.first() {
                    if !Path::new(argument).exists() {
                        if let Some((name, why)) =
                            REMOVED_COMMANDS.iter().find(|(name, _)| name == argument)
                        {
                            eprintln!("error: `mask {name}` was removed in 2.0 — {why}");
                            eprintln!("hint: `mask --help` lists what is left");
                            return Ok(2);
                        }
                    }
                }
            }
            let config = Config::load(cli.config.as_deref())?;
            cmd_quick_mask(&input, &flags, &config, interactive, colorize)
        }
        Some(command) => {
            let config = Config::load(cli.config.as_deref())?;
            match command {
                Command::Check {
                    text,
                    explain,
                    json,
                    strict,
                } => cmd_check(&text, explain, json, strict, &config, interactive, colorize),
                Command::Audit {
                    files,
                    strict,
                    no_output,
                } => cmd_audit(&files, strict, no_output, &config, interactive, colorize),
                Command::Dict { action } => match action {
                    DictAction::Add { term, kind, file } => cmd_dict_add(
                        &term,
                        &kind,
                        file.as_deref(),
                        &config,
                        global_flags.allow_agent_host,
                        colorize,
                    ),
                    DictAction::List { file } => cmd_dict_list(file.as_deref(), &config, colorize),
                    DictAction::Check { file } => {
                        cmd_dict_check(file.as_deref(), &config, colorize)
                    }
                },
                Command::Structure { text, calibrate } => {
                    cmd_structure(&text, calibrate, &config, colorize)
                }
                Command::Constitutive { mode, capacity } => {
                    cmd_constitutive(&mode, capacity, colorize)
                }
                Command::Restore {
                    file,
                    original,
                    out,
                    vault_path,
                    allow_agent_host,
                } => cmd_restore(
                    RestoreOptions {
                        file,
                        original,
                        out,
                        vault_path,
                        // The top-level flag's help says "export/restore", so
                        // it governs restore too — it used to be silently
                        // ignored here, and only the subcommand's own flag
                        // (which must follow `restore`) worked.
                        allow_agent_host: allow_agent_host || global_flags.allow_agent_host,
                    },
                    &config,
                    colorize,
                ),
                Command::Setup { .. } | Command::Update { .. } | Command::Quick(_) => {
                    unreachable!("handled above")
                }
            }
        }
    }
}

/// The commands that open the vault refuse a shell that belongs to an AI agent.
///
/// The vault is the re-identification key: what it protects is not a network
/// port any more but the one artefact that turns pseudonyms back into people.
/// The override flag is still the deliberate way out, exactly as it was for
/// `mask serve` in 1.x.
///
/// An unproven origin is refused too, but only when nothing vouches for it: a
/// controlling terminal vouches for a chain that was merely unreadable, never
/// for one that was reset by re-parenting — a detached process keeps the
/// terminal it inherited, and an inherited terminal says nothing about who
/// started it (see `guard::terminal_vouches_for`).
fn refuse_agent_host(action_guard: &str, config: &Config, allow_agent_host: bool) -> Result<()> {
    let _ = config;
    if allow_agent_host {
        return Ok(());
    }
    match crate::guard::agent_origin() {
        crate::guard::Origin::Agent(origin) => bail!(
            "{}",
            crate::guard::agent_host_refusal_for(action_guard, &origin)
        ),
        crate::guard::Origin::Unproven(reason) => {
            if crate::guard::terminal_vouches_for(&reason) {
                return Ok(());
            }
            bail!(
                "{}",
                crate::guard::unproven_host_refusal_for(action_guard, &reason)
            )
        }
        crate::guard::Origin::Proven => Ok(()),
    }
}

#[derive(Subcommand, Debug)]
enum DictAction {
    /// add a term (or correct its type)
    Add {
        /// the term to register
        term: String,
        /// entity type: person, org, location, address, phone, email, account,
        /// card, secret
        #[arg(short = 't', long = "type", default_value = "person")]
        kind: String,
        /// dictionary file (default: [mask].dictionary, else ./dictionary.tsv)
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// print every registered term
    List {
        /// dictionary file (default: [mask].dictionary, else ./dictionary.tsv)
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// validate the file; reports counts and line numbers, never values
    Check {
        /// dictionary file (default: [mask].dictionary, else ./dictionary.tsv)
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

// --- session / config helpers ------------------------------------------------

/// Build the session one command runs with: the dictionary, the detector and
/// the judge/confirmation chain in front of the spans nobody could vouch for.
fn session_for(config: &Config, interactive: bool) -> Result<Session> {
    let dictionary = match &config.dictionary_path {
        Some(path) => UserDictionary::load(path)
            .with_context(|| format!("cannot load dictionary {}", path.display()))?,
        None => UserDictionary::new(),
    };
    let judge = config.judge.build();
    let confirmer: Arc<dyn Confirmer> = if interactive {
        Arc::new(TerminalConfirmer::new(config.dictionary_path.clone()))
    } else {
        Arc::new(NonInteractive)
    };
    Ok(
        Session::with_capacity(dictionary, config.use_ner, config.session_capacity)
            .with_adjudicator(Adjudicator::new(
                judge,
                Some(confirmer),
                config.judge.context_chars,
            )),
    )
}

// --- rendering ---------------------------------------------------------------

/// Counts per entity type, ordered by label; shared by `check`, `audit` and
/// the quick-mask report.
fn type_counts(result: &DetectionResult) -> Vec<(&'static str, usize)> {
    let mut by_type: Vec<(&'static str, usize)> = Vec::new();
    for entity in &result.entities {
        let label = type_ja(entity.kind);
        match by_type.iter_mut().find(|(name, _)| *name == label) {
            Some((_, count)) => *count += 1,
            None => by_type.push((label, 1)),
        }
    }
    by_type.sort_by_key(|(name, _)| *name);
    by_type
}

fn type_summary(by_type: &[(&'static str, usize)], empty: &str) -> String {
    if by_type.is_empty() {
        empty.to_string()
    } else {
        let parts: Vec<String> = by_type
            .iter()
            .map(|(name, count)| format!("{name} {count}"))
            .collect();
        format!("  ({})", parts.join(", "))
    }
}

/// Indicator report for `mask check` (pure; text output separate).
pub fn render_check(masked: &str, result: &DetectionResult, colorize: bool) -> String {
    let by_type = type_counts(result);
    let summary = type_summary(&by_type, "  (nothing found — check the dictionary)");
    let lines = [
        format!(
            "  {} detected edge   {} entities{}",
            light(!result.entities.is_empty(), colorize),
            paint(&result.entities.len().to_string(), BOLD, colorize),
            summary
        ),
        format!(
            "  {} ready          {}  ({} char{})",
            light(true, colorize),
            paint("⟦token⟧ is what replaces a value", DIM, colorize),
            masked.chars().count(),
            if masked.chars().count() == 1 { "" } else { "s" }
        ),
    ];
    lines.join("\n")
}

/// Report for `mask check --explain`: one line per accepted span, with the
/// layer and rule that accepted it. Offsets and labels only — the matched text
/// is deliberately absent so the report can be pasted into an issue.
pub fn render_explain(explanations: &[Explanation]) -> String {
    if explanations.is_empty() {
        return "  (nothing accepted — no rule matched)".to_string();
    }
    let mut lines = vec!["    span        layer  kind      rule".to_string()];
    for explanation in explanations {
        let entity = &explanation.entity;
        lines.push(format!(
            "  {:>4}..{:<4} {:<6} {:<9} {}",
            entity.start,
            entity.end,
            source_label(entity.source),
            entity.kind.as_str(),
            explanation.reason
        ));
    }
    lines.join("\n")
}

fn source_label(source: Source) -> &'static str {
    match source {
        Source::Rule => "rule",
        Source::Dict => "dict",
        Source::Ner => "ner",
        Source::Suspect => "suspect",
    }
}

/// The judge's one report line, when a judge was involved at all.
fn judge_line(stats: &JudgeStats, colorize: bool) -> Option<String> {
    (!stats.is_empty()).then(|| paint(&stats.line(), DIM, colorize))
}

/// Report for `mask audit` (pure). Locations and counts only: the audited
/// values never enter the report, so it can be pasted into an issue.
pub fn render_audit(
    label: &str,
    text: &str,
    result: &DetectionResult,
    suspicions: &[Suspicion],
    colorize: bool,
) -> String {
    let by_type = type_counts(result);
    let mut lines = vec![
        format!(
            "{} audit           {}  ({} char{})",
            light(true, colorize),
            paint(label, DIM, colorize),
            text.chars().count(),
            if text.chars().count() == 1 { "" } else { "s" }
        ),
        format!(
            "  entities        {}{}",
            result.entities.len(),
            type_summary(&by_type, "  (nothing found — check the dictionary)")
        ),
        format!(
            "{} suspicious      {}{}",
            light(suspicions.is_empty(), colorize),
            suspicions.len(),
            if suspicions.is_empty() {
                String::new()
            } else {
                paint(
                    "  (names before an honorific, key-shaped strings)",
                    YELLOW,
                    colorize,
                )
            }
        ),
    ];
    for hint in suspicions.iter().take(20) {
        lines.push(format!("    line {}", hint.line));
    }
    if suspicions.len() > 20 {
        lines.push(format!("    … {} more", suspicions.len() - 20));
    }
    if !suspicions.is_empty() {
        lines.push(format!(
            "  next            {} and re-run: the span stays as it is until then",
            paint("`mask dict add <term> person`", DIM, colorize)
        ));
    }
    lines.join("\n")
}

/// Indicator report for a quick mask (`mask FILE`, `mask '…'`, `mask < file`).
///
/// The same discipline as [`render_audit`]: counts and line numbers, never the
/// audited values. `target` is `None` when the masked text went to stdout.
pub fn render_quick_mask(
    label: &str,
    target: Option<&Path>,
    text: &str,
    result: &DetectionResult,
    suspicions: &[Suspicion],
    colorize: bool,
) -> String {
    let by_type = type_counts(result);
    let destination = match target {
        Some(path) => paint(&path.display().to_string(), DIM, colorize),
        None => paint("stdout", DIM, colorize),
    };
    let chars = text.chars().count();
    let mut lines = vec![
        format!(
            "{} quick mask       {} → {}  ({} char{})",
            light(true, colorize),
            paint(label, DIM, colorize),
            destination,
            chars,
            if chars == 1 { "" } else { "s" }
        ),
        format!(
            "  entities        {}{}",
            result.entities.len(),
            type_summary(&by_type, "  (nothing found — check the dictionary)")
        ),
        format!(
            "{} suspicious      {}{}",
            light(suspicions.is_empty(), colorize),
            suspicions.len(),
            if suspicions.is_empty() {
                String::new()
            } else {
                paint(
                    "  (names before an honorific, key-shaped strings)",
                    YELLOW,
                    colorize,
                )
            }
        ),
    ];
    for hint in suspicions.iter().take(20) {
        lines.push(format!("    line {}", hint.line));
    }
    if suspicions.len() > 20 {
        lines.push(format!("    … {} more", suspicions.len() - 20));
    }
    if !suspicions.is_empty() {
        lines.push(format!(
            "  next            {} and run it again: the span stays as it is until then",
            paint("`mask dict add <term> person`", DIM, colorize)
        ));
    }
    lines.join("\n")
}

/// Validation report for `mask dict check` (pure). Counts and line numbers
/// only: the file's contents never enter the output, so it can be pasted into
/// a bug report.
pub fn render_dict_check(path: &Path, report: &ParseReport, colorize: bool) -> String {
    let ok = report.skipped == 0;
    let mut lines = vec![
        format!(
            "{} dictionary      {}  ({} term{})",
            light(ok, colorize),
            paint(&path.display().to_string(), DIM, colorize),
            report.terms,
            if report.terms == 1 { "" } else { "s" }
        ),
        format!("{} skipped lines   {}", light(ok, colorize), report.skipped),
    ];
    if !report.skipped_lines.is_empty() {
        let shown: Vec<String> = report
            .skipped_lines
            .iter()
            .take(10)
            .map(usize::to_string)
            .collect();
        let more = if report.skipped_lines.len() > 10 {
            format!(" … {} more", report.skipped_lines.len() - 10)
        } else {
            String::new()
        };
        lines.push(format!(
            "  {}",
            paint(
                &format!("line {}{more}", shown.join(", ")),
                YELLOW,
                colorize
            )
        ));
    }
    lines.join("\n")
}

// --- subcommands -------------------------------------------------------------

fn read_prompt(args: &[String]) -> Option<String> {
    if !args.is_empty() {
        return Some(args.join(" "));
    }
    read_stdin_text()
}

/// Read all of stdin when it is a pipe or a file, never when it is a terminal.
fn read_stdin_text() -> Option<String> {
    let mut stdin = std::io::stdin();
    if stdin.is_terminal() {
        return None;
    }
    let mut buffer = String::new();
    match stdin.read_to_string(&mut buffer) {
        Ok(_) if !buffer.is_empty() => Some(buffer),
        _ => None,
    }
}

/// The output gate, applied before anything is written or printed.
///
/// A `true` return means it fired and the caller must not write: the report has
/// been printed, and the command exits 1.
fn gate_refused(output: &str, masked: &str, session: &Session, colorize: bool) -> bool {
    let hits = crate::gate::scan(output, masked, &session.pseudonyms.raw_values());
    report_gate(&hits, colorize)
}

/// The gate over the name this run is about to create. `mask 山田太郎.md` writes
/// `山田太郎_masked.md` — the name is written text too, and it used to be the
/// one artefact the gate never read.
fn name_gate_refused(target: &Path, session: &Session, colorize: bool) -> bool {
    let Some(name) = target.file_name() else {
        return false;
    };
    let hits = crate::gate::scan_names(
        &[name.to_string_lossy().into_owned()],
        &session.pseudonyms.raw_values(),
    );
    report_gate(&hits, colorize)
}

fn report_gate(hits: &[crate::gate::GateHit], colorize: bool) -> bool {
    if hits.is_empty() {
        return false;
    }
    eprintln!(
        "{}",
        paint("[output gate] refusing to write", RED, colorize)
    );
    eprintln!("{}", crate::gate::render(hits, colorize));
    true
}

/// Structure mode: mask every noun, keep the predicate frame.
///
/// Both gates run before anything reaches stdout: a bound value that survived
/// or a noun the masker skipped refuses the whole output (exit 1) — the mode
/// is the strict end of the tool, not the convenient one.
#[cfg(feature = "structure")]
fn cmd_structure(args: &[String], calibrate: bool, config: &Config, colorize: bool) -> Result<i32> {
    let structurer = config.structure.command.clone().map(|argv| {
        crate::structure::Structurer::new(argv, config.structure.timeout_seconds)
            .with_verify_pass(config.structure.verify_pass)
    });
    let mut table = crate::structure::TypeTable::from_config(
        &config.structure.types,
        &config.structure.coarsen,
    )?;
    if let Some(project) =
        crate::structure::ProjectTypes::load(std::path::Path::new("mask.types.toml"))?
    {
        table.merge_project(project)?;
    }
    if calibrate {
        // The calibration measures the configured structurer against the family
        // the deterministic layers keep; it writes nothing and never sends text
        // anywhere but the operator's own command.
        let Some(structurer) = structurer.as_ref() else {
            eprintln!("  calibrate      tokenizer only — nothing to calibrate");
            return Ok(0);
        };
        let report = crate::structure::calibrate(structurer, table, config.session_capacity)?;
        eprintln!(
            "  calibrate      cases {}, missed {}, found {}",
            report.cases, report.missed, report.found
        );
        return Ok(0);
    }
    let Some(text) = read_prompt(args) else {
        eprintln!("error: no text given (pass it as an argument or pipe via stdin)");
        return Ok(1);
    };
    // Registered terms outrank every keep decision of the mode, and the
    // registration gate re-checks the output: a term the operator listed must
    // not survive, whatever its part of speech.
    let dictionary = match &config.dictionary_path {
        Some(path) => Some(
            UserDictionary::load(path)
                .with_context(|| format!("cannot load dictionary {}", path.display()))?,
        ),
        None => None,
    };
    let outcome = crate::structure::run(
        &text,
        config.session_capacity,
        structurer.as_ref(),
        table,
        dictionary.as_ref(),
    )?;
    if !outcome.value_hits.is_empty() {
        eprintln!(
            "{}",
            paint("[output gate] refusing to write", RED, colorize)
        );
        eprintln!("{}", crate::gate::render(&outcome.value_hits, colorize));
        return Ok(1);
    }
    if !outcome.noun_leaks.is_empty() {
        eprintln!("{}", paint("[noun gate] refusing to write", RED, colorize));
        eprintln!("{}", crate::structure::render_report(&outcome));
        eprintln!("  next            register the term or report the span; nothing was written");
        return Ok(1);
    }
    if !outcome.registered_leaks.is_empty() {
        eprintln!(
            "{}",
            paint("[registered gate] refusing to write", RED, colorize)
        );
        eprintln!("{}", crate::structure::render_report(&outcome));
        eprintln!("  next            a registered term survived; nothing was written");
        return Ok(1);
    }
    if !outcome.frame_leaks.is_empty() {
        eprintln!("{}", paint("[frame gate] refusing to write", RED, colorize));
        eprintln!("{}", crate::structure::render_report(&outcome));
        eprintln!("  next            the projection damaged the frame; nothing was written");
        return Ok(1);
    }
    if !outcome.kana_leaks.is_empty() {
        eprintln!("{}", paint("[kana gate] refusing to write", RED, colorize));
        eprintln!("{}", crate::structure::render_report(&outcome));
        eprintln!("  next            a kana run survived the gate; nothing was written");
        return Ok(1);
    }
    print!("{}", outcome.masked.text);
    eprintln!(
        "{} structure      {} chars",
        light(true, colorize),
        text.chars().count()
    );
    eprintln!("{}", crate::structure::render_report(&outcome));
    eprintln!(
        "  one-way: this table lives in this process only — the masked text cannot be restored."
    );
    Ok(0)
}

/// Constitutive mode: read raw bytes from stdin (a terminal is never read),
/// mask every content run, write the whole result to stdout at once. Any
/// failure — invalid UTF-8 in mode `a`, capacity exceeded, a failed pre-write
/// invariant check — prints nothing to stdout and exits non-zero
/// (fail-closed). The token mapping lives in this process only: like
/// `mask structure`, this mode is one-way.
fn cmd_constitutive(mode: &str, capacity: Option<u64>, colorize: bool) -> Result<i32> {
    let mode = match crate::constitutive::Mode::parse(mode) {
        Some(mode) => mode,
        None => {
            eprintln!("error: unknown constitutive mode `{mode}` (expected a, b, f or auto)");
            return Ok(2);
        }
    };
    let capacity = match capacity {
        None => crate::constitutive::DEFAULT_CAPACITY,
        Some(n) => match crate::constitutive::check_capacity(n) {
            Ok(c) => c,
            Err(error) => {
                eprintln!("error: {error}");
                return Ok(2);
            }
        },
    };
    let mut stdin = std::io::stdin();
    if stdin.is_terminal() {
        eprintln!("error: no input: pipe bytes via stdin (a terminal is never read)");
        return Ok(1);
    }
    let mut input = Vec::new();
    stdin.read_to_end(&mut input).context("cannot read stdin")?;
    match crate::constitutive::run(mode, &input, capacity) {
        Ok(result) => {
            use std::io::Write;
            let mut stdout = std::io::stdout().lock();
            stdout.write_all(&result.output)?;
            stdout.flush()?;
            eprintln!(
                "{} constitutive {}  {} tokens  path {}",
                light(true, colorize),
                mode.as_str(),
                result.mapping.len(),
                result.path.as_str(),
            );
            eprintln!(
                "  one-way: this table lives in this process only — the masked output cannot be restored."
            );
            Ok(0)
        }
        Err(error) => {
            eprintln!("error: {error}");
            Ok(1)
        }
    }
}

#[cfg(not(feature = "structure"))]
fn cmd_structure(
    _args: &[String],
    _calibrate: bool,
    _config: &Config,
    _colorize: bool,
) -> Result<i32> {
    eprintln!(
        "error: this build has no structure mode — it is part of the default build, and this \
         one was built with --no-default-features. Rebuild without --no-default-features, \
         or add --features structure"
    );
    Ok(1)
}

fn cmd_check(
    args: &[String],
    explain: bool,
    json: bool,
    strict: bool,
    config: &Config,
    interactive: bool,
    colorize: bool,
) -> Result<i32> {
    let Some(text) = read_prompt(args) else {
        eprintln!("error: no text given (pass it as an argument or pipe via stdin)");
        return Ok(1);
    };
    let mut session = session_for(config, interactive)?;
    let (masked, result, suspicions) = session.masked_conservatively(&text)?;
    let stats = session.judge_stats();
    // Detection already ran in `masked_conservatively`; explain re-runs the
    // layers for labels only, so enabling it cannot change what is masked.
    let explanations = explain.then(|| session.explain(&text));
    if json {
        // One machine-readable line on stderr, counts only: the contract
        // `mask-guard` parses to decide "this message carries PII". stdout
        // stays the masked text so `--json` composes with pipes.
        let mut by_type = serde_json::Map::new();
        for entity in &result.entities {
            let entry = by_type
                .entry(entity.kind.as_str().to_string())
                .or_insert_with(|| json!(0));
            if let Some(count) = entry.as_u64() {
                *entry = json!(count + 1);
            }
        }
        eprintln!(
            "{}",
            serde_json::to_string(&json!({
                "entities": result.entities.len(),
                "by_type": by_type,
                "suspicions": suspicions.len(),
            }))?
        );
    }
    let refused = gate_refused("stdout", &masked, &session, colorize);
    if !refused {
        println!("{masked}");
    }
    if !json {
        eprintln!("{}", paint("[mask check]", DIM, colorize));
        eprintln!("{}", render_check(&masked, &result, colorize));
        if let Some(line) = judge_line(&stats, colorize) {
            eprintln!("{line}");
        }
        if let Some(explanations) = explanations {
            eprintln!("{}", paint("[explain]", DIM, colorize));
            eprintln!("{}", render_explain(&explanations));
            // Opt-in and local only: no log and no report ever carries a raw
            // value. Printed to stderr so stdout stays the pipeable masked text.
            eprintln!(
                "{}",
                paint(
                    "[mask check] explain — raw values (local only)",
                    YELLOW,
                    colorize
                )
            );
            for entity in &result.entities {
                eprintln!(
                    "  {} {} ({}..{})",
                    // A document may be printed here, so it is escaped: this is
                    // a terminal, and a CSI/OSC sequence would act on it.
                    paint(&crate::terminal::escape(&entity.text), YELLOW, colorize),
                    type_ja(entity.kind),
                    entity.start,
                    entity.end
                );
            }
        }
    }
    if strict && !suspicions.is_empty() {
        eprintln!(
            "{}",
            paint(
                "[mask check] --strict: a likely miss was found — register the term before sharing",
                YELLOW,
                colorize
            )
        );
        return Ok(1);
    }
    Ok(if refused { 1 } else { 0 })
}

fn cmd_audit(
    files: &[PathBuf],
    strict: bool,
    no_output: bool,
    config: &Config,
    interactive: bool,
    colorize: bool,
) -> Result<i32> {
    let inputs = read_audit_inputs(files)?;
    let mut session = session_for(config, interactive)?;
    let multiple = inputs.len() > 1;
    let mut suspicious = 0usize;
    let mut refused = false;
    for (label, text) in &inputs {
        // `audit` is the review surface, so it masks what a detector claimed and
        // reports the rest: a likely miss has to stay visible in the output for
        // the line number next to it to mean anything. The gross-over-mask
        // entrance is the quick mask and the export.
        let (masked, result) = session.masked(text)?;
        let hints = scan_suspicions(text, &result);
        suspicious += hints.len();
        if !no_output {
            if gate_refused(label, &masked, &session, colorize) {
                refused = true;
            } else {
                if multiple {
                    println!("==> {label} <==");
                }
                println!("{masked}");
                if multiple {
                    println!();
                }
            }
        }
        eprintln!("{}", render_audit(label, text, &result, &hints, colorize));
    }
    if let Some(line) = judge_line(&session.judge_stats(), colorize) {
        eprintln!("{line}");
    }
    if refused {
        return Ok(1);
    }
    if strict && suspicious > 0 {
        return Ok(1);
    }
    Ok(0)
}

/// Files plus `-` for stdin, or stdin alone when no path is given.
fn read_audit_inputs(files: &[PathBuf]) -> Result<Vec<(String, String)>> {
    if files.is_empty() {
        let Some(text) = read_stdin_text() else {
            bail!("no input: name files or pipe text via stdin");
        };
        return Ok(vec![("stdin".to_string(), text)]);
    }
    let mut inputs: Vec<(String, String)> = Vec::new();
    for path in files {
        if path.to_str() == Some("-") {
            let Some(text) = read_stdin_text() else {
                bail!("cannot read '-' from a terminal: pipe the text");
            };
            inputs.push(("stdin".to_string(), text));
            continue;
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        inputs.push((path.display().to_string(), text));
    }
    Ok(inputs)
}

/// Where `mask dict ...` reads and writes: `--file`, then `[mask].dictionary`,
/// then the working-directory convention `./dictionary.tsv`.
fn dictionary_path(config: &Config, file: Option<&Path>) -> PathBuf {
    file.map(Path::to_path_buf)
        .or_else(|| config.dictionary_path.clone())
        .unwrap_or_else(|| PathBuf::from("dictionary.tsv"))
}

fn cmd_dict_add(
    term: &str,
    kind: &str,
    file: Option<&Path>,
    config: &Config,
    allow_agent_host: bool,
    colorize: bool,
) -> Result<i32> {
    // A dictionary write is an operator action like the vault ones: the keep
    // direction turns it into an unmasking primitive (a term flipped to `keep`
    // stays visible in every later run), so the runtime gate covers it too —
    // the repository hook must not be the only control on dictionary writes
    // (the run-4 finding agent-guard-hard-rules-bypassed-by-variable-indirection).
    refuse_agent_host("edit the dictionary", config, allow_agent_host)?;
    let Some(kind) = TermKind::from_name(kind) else {
        let mut names: Vec<&str> = EntityType::ALL.iter().map(|kind| kind.as_str()).collect();
        names.push(TermKind::KEEP);
        eprintln!(
            "error: unknown type {kind:?}; expected one of {}",
            names.join(", ")
        );
        return Ok(2);
    };
    let path = dictionary_path(config, file);
    let outcome = match append_or_update(&path, term, kind) {
        Ok(outcome) => outcome,
        Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
            eprintln!("error: {error}");
            return Ok(2);
        }
        Err(error) => {
            return Err(error).with_context(|| format!("cannot write {}", path.display()))
        }
    };
    let terms = UserDictionary::load(&path)
        .with_context(|| format!("cannot read {}", path.display()))?
        .size();
    let verb = match outcome {
        AddOutcome::Added => format!("added {kind}"),
        AddOutcome::Updated { from: Some(from) } => format!("updated {from} -> {kind}"),
        AddOutcome::Updated { from: None } => format!("repaired -> {kind}"),
        AddOutcome::Unchanged => format!("already registered as {kind}"),
    };
    println!(
        "{verb} {}  {}  ({} term{})",
        term.trim(),
        paint(&path.display().to_string(), DIM, colorize),
        terms,
        if terms == 1 { "" } else { "s" }
    );
    match config.dictionary_path.as_deref() {
        None => eprintln!(
            "note: mask.toml has no [mask].dictionary — add `dictionary = \"{}\"` so the tool loads this file",
            path.display()
        ),
        Some(configured) if !same_file(configured, &path) => eprintln!(
            "note: mask.toml points at {}; this edit is in a different file",
            configured.display()
        ),
        Some(_) => eprintln!(
            "{}",
            paint("[mask] the next run picks this up", DIM, colorize)
        ),
    }
    Ok(0)
}

/// Same file, even when one path is relative and the other is not.
fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn cmd_dict_list(file: Option<&Path>, config: &Config, colorize: bool) -> Result<i32> {
    let path = dictionary_path(config, file);
    let dictionary = match UserDictionary::load(&path) {
        Ok(dictionary) => dictionary,
        // Listing is the one command where "no file yet" is an answer.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => UserDictionary::new(),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot load dictionary {}", path.display()))
        }
    };
    if dictionary.is_empty() {
        eprintln!("(no terms in {})", path.display());
        return Ok(0);
    }
    let mut entries: Vec<(&str, TermKind)> = dictionary.entries().collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    for (term, kind) in entries {
        println!("{term}\t{kind}");
    }
    eprintln!(
        "{}",
        paint(
            &format!("[mask] {} term(s) in {}", dictionary.size(), path.display()),
            DIM,
            colorize
        )
    );
    Ok(0)
}

fn cmd_dict_check(file: Option<&Path>, config: &Config, colorize: bool) -> Result<i32> {
    let path = dictionary_path(config, file);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "error: dictionary {} not found (nothing registered yet)",
                path.display()
            );
            return Ok(1);
        }
        Err(error) => return Err(error).with_context(|| format!("cannot read {}", path.display())),
    };
    let (_, report) = UserDictionary::parse_report(&text);
    println!("{}", render_dict_check(&path, &report, colorize));
    if report.skipped > 0 {
        eprintln!(
            "{}",
            paint(
                "[mask] skipped lines are ignored; fix them or they never mask",
                YELLOW,
                colorize
            )
        );
        return Ok(1);
    }
    Ok(0)
}

// --- quick mask (no subcommand) ---------------------------------------------

/// The flags a quick-mask invocation carries. clap hands an unrecognized first
/// token — and everything after it — over untouched, so a flag typed after the
/// file arrives here instead of being parsed: `mask notes.md --force` is the
/// order people write.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct QuickFlags {
    pub force: bool,
    pub stdout: bool,
    /// the arguments are text, file or not (`mask --text notes.md`)
    pub text: bool,
    /// exit 1 when a likely miss is found, like `mask audit --strict`
    pub strict: bool,
    /// export: copy files this build cannot vouch for verbatim
    pub copy_unknown: bool,
    /// export/restore: run even though this shell belongs to an AI agent
    pub allow_agent_host: bool,
    /// export: the vault directory (default: the user config directory's)
    pub vault_path: Option<PathBuf>,
}

fn parse_quick_args(args: &[String]) -> Result<(Vec<String>, QuickFlags), String> {
    let mut input = Vec::with_capacity(args.len());
    let mut flags = QuickFlags::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--force" => flags.force = true,
            "--stdout" => flags.stdout = true,
            "--text" => flags.text = true,
            "--strict" => flags.strict = true,
            "--copy-unknown" => flags.copy_unknown = true,
            "--allow-agent-host" => flags.allow_agent_host = true,
            "--vault-path" => match args.next() {
                Some(path) => flags.vault_path = Some(PathBuf::from(path)),
                None => return Err("--vault-path needs a directory".to_string()),
            },
            other if other.starts_with('-') && other != "-" => {
                return Err(format!(
                    "unknown option {other} for quick mask — `mask --help` lists the commands"
                ))
            }
            other => input.push(other.to_string()),
        }
    }
    Ok((input, flags))
}

/// What a no-subcommand invocation means.
#[derive(Debug, PartialEq, Eq)]
pub enum QuickInput {
    /// Every argument names an existing file.
    Files(Vec<PathBuf>),
    /// The text itself. `missing_path` is the one guess the CLI makes, and the
    /// caller says so out loud: a typo'd path must not look like a success.
    Text { text: String, missing_path: bool },
    /// No argument, or `-`: stdin (never a terminal).
    Stdin,
}

/// Resolve `mask <input…>` between a file and a string, and say which rule ran.
///
/// - `--text` → the arguments are the text, whatever they name
/// - no argument (or `-`) → stdin mode; a terminal is never read
/// - every argument is an existing file → file mode
/// - exactly one argument that names no file → string mode, reported on stderr
/// - anything else (several non-files, a directory) → refused, because guessing
///   would mask something other than what the caller named
pub fn resolve_quick_input(args: &[String], flags: &QuickFlags) -> Result<QuickInput, String> {
    if flags.text {
        if args.is_empty() {
            return Err("--text needs the text: `mask --text '090-1234-5678'`".to_string());
        }
        return Ok(QuickInput::Text {
            text: args.join(" "),
            missing_path: false,
        });
    }
    if args.is_empty() {
        return Ok(QuickInput::Stdin);
    }
    if args.len() == 1 && args[0] == "-" {
        return Ok(QuickInput::Stdin);
    }
    let mut files = Vec::with_capacity(args.len());
    for arg in args {
        let path = PathBuf::from(arg);
        if path.is_file() {
            files.push(path);
            continue;
        }
        if path.exists() {
            return Err(format!("{} is not a file", path.display()));
        }
        if args.len() == 1 {
            return Ok(QuickInput::Text {
                text: arg.clone(),
                missing_path: true,
            });
        }
        return Err(format!(
            "{arg:?} is not a file, and several arguments that are not files are \
             ambiguous: name existing files, or use `mask --text '…'`"
        ));
    }
    Ok(QuickInput::Files(files))
}

/// Does this argument look like a path rather than a sentence?
///
/// Only the *note* depends on this — what gets masked is the same either way —
/// so it can be a shape check rather than a promise: something with a separator,
/// a leading `.`/`~`, or a short alphabetic extension is reported as a file name
/// that was not found.
pub fn looks_like_a_path(argument: &str) -> bool {
    if argument.contains('/')
        || argument.contains('\\')
        || argument.starts_with('.')
        || argument.starts_with('~')
    {
        return true;
    }
    match argument.rsplit_once('.') {
        Some((stem, extension)) => {
            !stem.is_empty()
                && (1..=8).contains(&extension.len())
                && extension.chars().all(|c| c.is_ascii_alphanumeric())
                && extension.chars().any(|c| c.is_ascii_alphabetic())
        }
        None => false,
    }
}

/// `notes.md` → `notes_masked.md`, next to the original and never over it.
pub fn masked_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_stem()
        .map(|stem| stem.to_os_string())
        .unwrap_or_default();
    name.push("_masked");
    if let Some(extension) = path.extension() {
        name.push(".");
        name.push(extension);
    }
    path.with_file_name(name)
}

fn cmd_quick_mask(
    args: &[String],
    flags: &QuickFlags,
    config: &Config,
    interactive: bool,
    colorize: bool,
) -> Result<i32> {
    // `mask DIR DST` is the cp-shaped export. A directory can never be
    // quick-masked, so the shape is unambiguous; one directory argument keeps
    // the old refusal (the message names the missing destination).
    if args.len() == 2 && !flags.text && !flags.stdout {
        let src = Path::new(&args[0]);
        if src.is_dir() {
            return cmd_export(
                src,
                Path::new(&args[1]),
                flags,
                config,
                interactive,
                colorize,
            );
        }
    }
    if args.len() == 1 && !flags.text && Path::new(&args[0]).is_dir() {
        eprintln!("error: {} is a directory", args[0]);
        eprintln!(
            "hint: name the destination — `mask {} <dst>` writes a masked working copy there",
            args[0]
        );
        return Ok(2);
    }
    let input = match resolve_quick_input(args, flags) {
        Ok(input) => input,
        Err(message) => {
            eprintln!("error: {message}");
            return Ok(2);
        }
    };
    // A flag that cannot mean anything is an error, not a shrug: `--force` on a
    // string would read as if it had overwritten something.
    let files = match &input {
        QuickInput::Files(files) => files.clone(),
        _ if flags.force || flags.stdout => {
            eprintln!("error: --force and --stdout apply to files only (`mask notes.md`)");
            return Ok(2);
        }
        _ => Vec::new(),
    };
    let mut session = session_for(config, interactive)?;
    let mut suspicious = 0usize;
    let mut refused = false;
    // Files this run actually wrote, for the delivery-time name re-check below.
    let mut written: Vec<PathBuf> = Vec::new();
    if !files.is_empty() && !flags.stdout && !flags.force {
        // Refuse before masking anything: a stale `_masked` file is a delivery
        // mistake, and half a run would leave the rest missing.
        let existing: Vec<PathBuf> = files
            .iter()
            .map(|path| masked_path(path))
            .filter(|target| target.exists())
            .collect();
        if !existing.is_empty() {
            for target in &existing {
                eprintln!(
                    "error: {} already exists (the original file is never modified)",
                    target.display()
                );
            }
            eprintln!(
                "hint: pass --force to overwrite, or --stdout to print the masked text instead"
            );
            return Ok(1);
        }
    }
    match input {
        QuickInput::Text { text, missing_path } => {
            if missing_path && looks_like_a_path(&text) {
                // The one guess in this path, said out loud: a typo'd file name
                // must not read like a successful mask of that file. A sentence
                // that merely names no file is not worth a warning.
                eprintln!(
                    "note: no such file `{text}` — masked it as text (`--text` says so explicitly)"
                );
            }
            let (masked, result, hints) = session.masked_conservatively(&text)?;
            suspicious += hints.len();
            if gate_refused("stdout", &masked, &session, colorize) {
                return Ok(1);
            }
            println!("{masked}");
            eprintln!(
                "{}",
                render_quick_mask("argument", None, &text, &result, &hints, colorize)
            );
        }
        QuickInput::Stdin => {
            let Some(text) = read_stdin_text() else {
                eprintln!(
                    "error: no input: name a file, quote the text, or pipe it (`mask < notes.md`)"
                );
                return Ok(2);
            };
            let (masked, result, hints) = session.masked_conservatively(&text)?;
            suspicious += hints.len();
            if gate_refused("stdout", &masked, &session, colorize) {
                return Ok(1);
            }
            println!("{masked}");
            eprintln!(
                "{}",
                render_quick_mask("stdin", None, &text, &result, &hints, colorize)
            );
        }
        QuickInput::Files(files) => {
            let multiple = files.len() > 1;
            for path in &files {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("cannot read {}", path.display()))?;
                let (masked, result, hints) = session.masked_conservatively(&text)?;
                suspicious += hints.len();
                let label = path.display().to_string();
                let target = masked_path(path);
                if name_gate_refused(&target, &session, colorize)
                    || gate_refused(&target.display().to_string(), &masked, &session, colorize)
                {
                    refused = true;
                    continue;
                }
                if flags.stdout {
                    if multiple {
                        println!("==> {label} <==");
                    }
                    println!("{masked}");
                    if multiple {
                        println!();
                    }
                    eprintln!(
                        "{}",
                        render_quick_mask(&label, None, &text, &result, &hints, colorize)
                    );
                } else {
                    write_file_atomic(&target, &masked, 0o600)?;
                    written.push(target.clone());
                    eprintln!(
                        "{}",
                        render_quick_mask(&label, Some(&target), &text, &result, &hints, colorize)
                    );
                }
            }
        }
    }
    // Delivery-time name re-check: the per-file check above ran against the
    // bindings current at that moment, so a value first bound by a LATER file
    // can still sit in an EARLIER file's name. Re-check every written target
    // against the session's final bindings before reporting success. The bail
    // is deliberately non-destructive (the files are already on disk) and
    // value-free: the gate report above identifies the value by hash only, so
    // the message never repeats it — delete the `_masked` files this run wrote
    // before sharing anything.
    for target in &written {
        if name_gate_refused(target, &session, colorize) {
            eprintln!(
                "error: a file this run already wrote has a name carrying a value bound later \
                 in the same run — delete the `_masked` files from this run before sharing them"
            );
            return Ok(1);
        }
    }
    if let Some(line) = judge_line(&session.judge_stats(), colorize) {
        eprintln!("{line}");
    }
    eprintln!("{}", one_way_note(colorize));
    if refused {
        return Ok(1);
    }
    if flags.strict && suspicious > 0 {
        eprintln!(
            "{}",
            paint(
                "[quick mask] --strict: a likely miss was found — register the term before sharing",
                YELLOW,
                colorize
            )
        );
        return Ok(1);
    }
    Ok(0)
}

/// The one thing a quick mask cannot do: it cannot be undone.
///
/// `check` and `audit` are dry runs, so the property is invisible there. A file
/// someone keeps and shares is not, and the mapping table that could restore it
/// dies with the process — by design (a `_masked` file needs no table, and no
/// table is left on disk to leak). `mask <src> <dst>` is the entrance that keeps
/// the way back, because it records its table in the vault.
fn one_way_note(colorize: bool) -> String {
    paint(
        "  one-way: this table lives in this process only — the masked text cannot be restored. \
         `mask RAW/ WORK/` (with a vault) is the route that keeps the way back.",
        DIM,
        colorize,
    )
}

/// Create `path` atomically (temp file next to it, then rename), mode `mode`.
///
/// Same shape as `mask dict add`: a reader never sees a half-written file, and
/// the permissions are set on the open handle rather than after the fact.
fn write_file_atomic(path: &Path, text: &str, mode: u32) -> Result<()> {
    write_bytes_atomic(path, text.as_bytes(), mode)
}

/// The same write for a payload that is not text: an encrypted original can be
/// any bytes, and `mask restore --original … -o FILE` must not round-trip them
/// through `from_utf8_lossy`.
///
/// The temp name carries 16 random bytes from the OS CSPRNG and is created
/// exclusively (`create_new` ⇔ `O_CREAT|O_EXCL`), so it can neither be reused
/// nor occupied in advance: `O_EXCL` fails with `EEXIST` for any existing entry
/// *and* for a symlink planted on that name (POSIX: `O_CREAT|O_EXCL` refuses a
/// symbolic link rather than following it), which is what closes the restore
/// path — `mask restore -o /tmp/out.txt` writes real values into a directory
/// another principal may be able to write. A stale entry is retried under a
/// fresh random name a few times and then reported, because a name that keeps
/// colliding is somebody else's entry, not bad luck.
///
/// The mode is applied to the created handle and then read back with `fstat`:
/// the creation mode alone is filtered through the umask, and a file that
/// already existed would keep its own mode. The rename stays the commit point.
fn write_bytes_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("{} has no file name", path.display()))?;
    let mut collided = 0u32;
    let (temp, mut file) = loop {
        let candidate = parent.join(format!(
            ".{}.{}.tmp",
            name.to_string_lossy(),
            crate::replace::random_hex(8)
        ));
        let mut options = std::fs::OpenOptions::new();
        // Exclusive creation is the whole guard: no existing entry, and no
        // symlink, can be opened or followed here.
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;
        match options.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && collided < 16 => {
                collided += 1;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot write {}", candidate.display()))
            }
        }
    };

    let written = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // fchmod on this very handle, then prove it: the requested mode is
            // the one the restored plaintext gets, or nothing is committed.
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            let actual = file.metadata()?.permissions().mode() & 0o777;
            let expected = mode & 0o777;
            if actual != expected {
                anyhow::bail!(
                    "refusing to commit a file with mode {actual:o} instead of {expected:o}"
                );
            }
        }
        Ok(())
    })();
    drop(file);
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(error).with_context(|| format!("cannot write {}", path.display()));
    }
    if let Err(error) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(error).with_context(|| format!("cannot write {}", path.display()));
    }
    Ok(())
}

// --- setup -------------------------------------------------------------------

struct SetupOptions {
    check: bool,
    force: bool,
    allow_agent_host: bool,
    vault: bool,
    vault_path: Option<PathBuf>,
    import: Option<PathBuf>,
}

/// Environment variables reqwest reads for its system proxy support. Reported
/// as set/unset only: a proxy URL may carry credentials.
const PROXY_VARIABLES: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];

fn cmd_setup(opts: SetupOptions, config: Option<&Path>, colorize: bool) -> Result<i32> {
    if opts.check {
        return cmd_setup_check(config, colorize);
    }
    if opts.vault {
        return cmd_setup_vault(
            opts.vault_path.as_deref(),
            opts.import.as_deref(),
            opts.allow_agent_host,
            colorize,
        );
    }
    refuse_agent_host(
        "write the config",
        &Config::from_env()?,
        opts.allow_agent_host,
    )?;

    let target = setup_target(config)?;
    if target.exists() && !opts.force {
        eprintln!(
            "{}",
            paint(
                &format!(
                    "[mask setup] {} already exists — nothing written",
                    target.display()
                ),
                YELLOW,
                colorize
            )
        );
        eprintln!(
            "hint: `mask setup --check` validates it without writing; `--force` regenerates it"
        );
        return Ok(1);
    }
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    std::fs::create_dir_all(&parent)
        .with_context(|| format!("cannot create {}", parent.display()))?;
    let dictionary = absolute_path(&parent.join("dictionary.tsv"));

    let config_text = setup_config_text(&dictionary);
    write_file_atomic(&target, &config_text, 0o600)?;
    // Never overwritten, not even by --force: it holds the operator's own terms
    // and `mask dict add` wrote them.
    let dictionary_created = if dictionary.exists() {
        false
    } else {
        write_file_atomic(&dictionary, SETUP_DICTIONARY_STUB, 0o600)?;
        true
    };

    let terms = UserDictionary::load(&dictionary)
        .map(|dictionary| dictionary.size())
        .unwrap_or(0);
    let mut lines = vec![
        format!(
            "{} config          {}  (mode 600)",
            light(true, colorize),
            paint(&target.display().to_string(), DIM, colorize)
        ),
        format!(
            "{} dictionary      {}{}",
            light(true, colorize),
            paint(&dictionary.display().to_string(), DIM, colorize),
            if dictionary_created {
                format!("  (created, {terms} terms)")
            } else {
                format!("  (left as it was, {terms} terms)")
            }
        ),
        format!("  proxy env       {}", proxy_env_summary(colorize)),
    ];
    // The "it works" line: the same detector the commands run, on a fixed
    // sample, with no network involved. Parsed from the text that was just
    // written, so what gets verified is the real file.
    match Config::from_toml(&config_text)
        .map_err(|error| format!("{error:#}"))
        .and_then(|config| masking_canary(&config).map_err(|error| format!("{error:#}")))
    {
        Ok((masked, entities)) => lines.push(format!(
            "{} masking         works — 「{}」→「{}」  ({} replac{}, local)",
            light(true, colorize),
            CANARY_SAMPLE,
            masked,
            entities,
            if entities == 1 { "ement" } else { "ements" }
        )),
        Err(reason) => lines.push(format!(
            "{} masking         {}",
            light(false, colorize),
            paint(&format!("not verified: {reason}"), RED, colorize)
        )),
    }
    lines.push(judge_check_line(&Config::from_env()?, colorize).render(colorize));
    println!("{}", lines.join("\n"));
    eprintln!("{}", paint("[mask setup] next", DIM, colorize));
    eprintln!(
        "  1. verify without printing a value:  mask setup --check{}",
        if config.is_some() {
            " --config <same path>"
        } else {
            ""
        }
    );
    eprintln!("  2. register the names your documents use:  mask dict add <term> --type person");
    eprintln!("  3. optional, and local only: uncomment [judge] to have a local AI check");
    eprintln!("     the ambiguous candidates instead of masking all of them");
    Ok(0)
}

/// The fixed sample the canary masks. Synthetic on purpose: proving that
/// masking works must not require — or reveal — anything of the operator's.
const CANARY_SAMPLE: &str = "山田太郎さんに 090-1234-5678 で連絡する";

/// Mask the sample through the same detector the commands use.
///
/// This is what makes "it works" observable at setup time: detection is local,
/// so it needs no key and no network. It fails closed — a sample that comes back
/// with a real value still in it is a failure, not a warning.
fn masking_canary(config: &Config) -> Result<(String, usize)> {
    let mut session = session_for(config, false)?;
    let (masked, result) = session.masked(CANARY_SAMPLE)?;
    if masked.contains("山田太郎") || masked.contains("090-1234-5678") {
        bail!("the sample came back unmasked; rules or dictionary are not being applied");
    }
    if result.entities.is_empty() {
        bail!("the sample produced no entities; check `[mask].use_ner` and the dictionary");
    }
    Ok((masked, result.entities.len()))
}

const SETUP_DICTIONARY_STUB: &str = "\
# mask dictionary: <term>\\t<type>, one term per line.
#
# `mask dict add <term> --type person` appends here. Anything the detector
# misses (`mask audit` points at the likely ones) belongs here.
#
# `--type keep` is the other direction: that term is *not* sensitive and stays
# visible (a product name, a role title, a word the detector misreads as a name).
";

/// Where `mask setup` writes: the config already in use, else the operator's
/// config directory, else `./mask.toml`.
///
/// Answering with the path *already in use* matters: writing to the user config
/// directory while a `./mask.toml` exists would silently shadow the latter.
pub fn setup_target(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    if let Ok(env) = std::env::var("MASK_CONFIG") {
        let trimmed = env.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let user = crate::config::user_config_path();
    if let Some(path) = user.as_deref().filter(|path| path.exists()) {
        return Ok(path.to_path_buf());
    }
    // The same provenance rule as `Config::resolve_path`, on the write side: a
    // config in the working directory is not the implicit target either —
    // every later run refuses to load it, so writing it here would create a
    // file the tool itself will not read.
    let local = PathBuf::from(crate::config::DEFAULT_CONFIG_NAME);
    if local.exists() {
        bail!(
            "refusing to write {} in the working directory implicitly: a checkout is where an \
             agent writes, and runs refuse to load a config from there. Pass --config {} \
             explicitly if you trust this file, or run `mask setup` where the operator config \
             directory is reachable",
            local.display(),
            local.display()
        );
    }
    match user {
        Some(path) => Ok(path),
        None => bail!(
            "no config directory is reachable (HOME is unset); pass --config explicitly so \
             the config has a home outside any checkout"
        ),
    }
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// One `mask` executable found on `PATH`, with what it answers to `--version`.
#[derive(Debug, Clone)]
pub struct PathEntry {
    pub path: PathBuf,
    pub version: Option<String>,
    /// The process asking the question, after canonicalization.
    pub current: bool,
}

/// Every `mask` executable on `PATH`, in the order the shell would try them.
pub fn path_entries() -> Vec<PathEntry> {
    let executable = format!("mask{}", std::env::consts::EXE_SUFFIX);
    let some_path = match std::env::var_os("PATH") {
        Some(path) => path,
        None => return Vec::new(),
    };
    let current = std::env::current_exe()
        .ok()
        .and_then(|path| std::fs::canonicalize(path).ok());
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut entries: Vec<PathEntry> = Vec::new();
    for dir in std::env::split_paths(&some_path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(&executable);
        if !candidate.is_file() {
            continue;
        }
        let canonical = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
        if seen.contains(&canonical) {
            continue;
        }
        seen.push(canonical.clone());
        entries.push(PathEntry {
            current: current.as_deref() == Some(canonical.as_path()),
            version: version_of(&candidate),
            path: candidate,
        });
    }
    entries
}

/// What `binary --version` says, as a bare version. `None` when it says
/// nothing this understands — a stale copy that predates the flag, a file
/// that is not mask at all, or one that hangs or floods: a broken or hostile
/// `mask` earlier on `PATH` must not be able to hang `mask update` or grow its
/// memory, so the probe runs under a short deadline and a small output cap,
/// and both a timeout and a cap breach are `None`.
fn version_of(binary: &Path) -> Option<String> {
    const VERSION_DEADLINE: Duration = Duration::from_secs(2);
    const VERSION_MAX_BYTES: usize = 4 * 1024;
    let mut child = std::process::Command::new(binary)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + VERSION_DEADLINE;

    // The reader thread: stdout is collected into a capped buffer. `None` on
    // the channel means the cap was breached; a disconnected channel with no
    // message means the reader died, which also fails closed.
    let (answer_tx, answer_rx) = std::sync::mpsc::channel::<Option<Vec<u8>>>();
    if let Some(mut stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut buffer: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match stdout.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        buffer.extend_from_slice(&chunk[..n]);
                        if buffer.len() > VERSION_MAX_BYTES {
                            let _ = answer_tx.send(None);
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = answer_tx.send(Some(buffer));
        });
    }

    // One loop, one deadline: the child's exit, the output's arrival and the
    // clock are polled together.
    let mut output: Option<Vec<u8>> = None;
    let mut reader_gone = false;
    let status = loop {
        if output.is_none() && !reader_gone {
            match answer_rx.try_recv() {
                Ok(Some(bytes)) => output = Some(bytes),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => reader_gone = true,
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if output.is_some() || reader_gone {
                    break status;
                }
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let output = output?;
    if !status.success() {
        return None;
    }
    version_from_output(&String::from_utf8_lossy(&output))
}

/// `mask 1.0.1` → `1.0.1`.
pub fn version_from_output(text: &str) -> Option<String> {
    let rest = text.trim();
    let rest = rest
        .strip_prefix("mask")
        .map(str::trim_start)
        .unwrap_or(rest);
    let candidate = rest.split_whitespace().next()?;
    let version = candidate.trim_start_matches('v');
    version
        .starts_with(|c: char| c.is_ascii_digit())
        .then(|| version.to_string())
}

/// Numeric components, so `1.10.0` compares above `1.9.3`. A component too
/// large for `u64` saturates at `u64::MAX` instead of wrapping to 0, so an
/// overflowing "latest" still reads as newer (fail closed to "behind").
fn version_key(version: &str) -> Vec<u64> {
    version
        .trim_start_matches('v')
        .split(['.', '-', '+'])
        .map(|part| match part.parse::<u64>() {
            Ok(n) => n,
            Err(e) if e.kind() == &std::num::IntErrorKind::PosOverflow => u64::MAX,
            Err(_) => 0,
        })
        .collect()
}

/// Does `restore --out` collide with the run's input or with an existing file?
///
/// The restored text carries every real value, so its destination is never
/// allowed to silently overwrite anything: not the masked input (the only
/// other copy), and not a file that already exists. `Ok(())` means the path
/// is fresh and distinct; `Err` refuses the run before anything is written.
pub fn restore_out_conflict(input: Option<&Path>, out: &Path) -> Result<()> {
    if let Some(input) = input {
        let same = match (std::fs::canonicalize(input), std::fs::canonicalize(out)) {
            (Ok(a), Ok(b)) => a == b,
            _ => input == out,
        };
        if same {
            bail!(
                "--out {} is the input file: restoring over the masked input would destroy it",
                out.display()
            );
        }
    }
    if out.exists() {
        bail!(
            "--out {} already exists: refusing to overwrite an existing file with restored text",
            out.display()
        );
    }
    Ok(())
}

pub fn is_behind(installed: &str, latest: &str) -> bool {
    version_key(installed) < version_key(latest)
}

/// `mask update` panel (pure). Version numbers and paths only — the same
/// numbers `mask --version` and `which -a mask` would print, in one place.
pub fn render_update(
    installed: &str,
    latest: Option<&str>,
    lookup_error: Option<&str>,
    entries: &[PathEntry],
    offline: bool,
    colorize: bool,
) -> String {
    let mut lines = vec![format!(
        "mask update — installed {}",
        paint(installed, BOLD, colorize)
    )];
    lines.push(String::new());
    lines.push(paint("PATH resolution (first match wins):", DIM, colorize));
    if entries.is_empty() {
        lines.push(paint(
            "  (no `mask` on PATH — you are running this binary by path)",
            YELLOW,
            colorize,
        ));
    }
    for (index, entry) in entries.iter().enumerate() {
        // A version string comes from executing another binary on PATH, so it
        // is rendered escaped like every other externally sourced byte.
        let version = entry
            .version
            .as_deref()
            .map(crate::terminal::escape)
            .unwrap_or_else(|| "?".to_string());
        let marker = if entry.current {
            paint("  (this binary)", DIM, colorize)
        } else if index == 0 {
            paint(
                "  ← first match, not the binary you are running",
                YELLOW,
                colorize,
            )
        } else {
            String::new()
        };
        lines.push(format!(
            "  {}. {}  {}{}",
            index + 1,
            paint(&entry.path.display().to_string(), DIM, colorize),
            version,
            marker
        ));
    }
    lines.push(String::new());
    match (offline, lookup_error, latest) {
        (true, _, _) => lines.push(paint("crates.io   not queried (--offline)", DIM, colorize)),
        (false, Some(error), _) => lines.push(format!(
            "{} crates.io   {}",
            light(false, colorize),
            paint(
                &crate::terminal::escape(&format!("could not be queried: {error}")),
                YELLOW,
                colorize
            )
        )),
        (false, None, Some(latest)) => {
            let behind = is_behind(installed, latest);
            // The feed's version string is network data: escape it like every
            // other externally sourced byte (the run-4 finding
            // mask-update-feed-string-unescaped-to-terminal).
            lines.push(format!(
                "{} crates.io   latest {}  {}",
                light(!behind, colorize),
                paint(&crate::terminal::escape(latest), BOLD, colorize),
                if behind {
                    paint("— behind", YELLOW, colorize)
                } else {
                    paint("— up to date", GREEN, colorize)
                }
            ));
        }
        (false, None, None) => lines.push(paint("crates.io   no answer", YELLOW, colorize)),
    }
    if let Some(first) = entries.first().filter(|entry| !entry.current) {
        // Only a *different* version is a problem: a dev tree running
        // `target/debug/mask` while an identical 2.0.0 sits on PATH is the
        // expected state, not a stale copy.
        if first.version.as_deref() != Some(installed) {
            lines.push(String::new());
            lines.push(format!(
                "{} a stale copy wins: bare `mask` runs {}{}",
                light(false, colorize),
                paint(&first.path.display().to_string(), YELLOW, colorize),
                match first.version.as_deref() {
                    Some(version) => format!(" ({})", crate::terminal::escape(version)),
                    None => " (it does not answer --version)".to_string(),
                }
            ));
        }
    }
    lines.join("\n")
}

/// Is there anything to do? Unknown answers count as "yes, look" — a version
/// nobody could confirm is not a version that is up to date.
fn update_needs_action(installed: &str, latest: Option<&str>, entries: &[PathEntry]) -> bool {
    if given_latest_needs_action(installed, latest) {
        return true;
    }
    match entries.first() {
        Some(first) if !first.current => first.version.as_deref() != Some(installed),
        _ => false,
    }
}

fn given_latest_needs_action(installed: &str, latest: Option<&str>) -> bool {
    match latest {
        Some(latest) => is_behind(installed, latest),
        None => true,
    }
}

async fn cmd_update(offline: bool, json: bool, timeout: f64, colorize: bool) -> Result<i32> {
    let installed = env!("CARGO_PKG_VERSION").to_string();
    let entries = path_entries();
    let mut latest: Option<String> = None;
    let mut lookup_error: Option<String> = None;
    if !offline {
        match fetch_latest_version(timeout).await {
            Ok(version) => latest = Some(version),
            Err(error) => lookup_error = Some(format!("{error:#}")),
        }
    }
    let up_to_date = latest
        .as_deref()
        .map(|latest| !is_behind(&installed, latest));
    if json {
        let paths: Vec<Value> = entries
            .iter()
            .map(|entry| {
                json!({
                    "path": entry.path.display().to_string(),
                    "version": entry.version,
                    "current": entry.current,
                })
            })
            .collect();
        let payload = json!({
            "installed": installed,
            "latest": latest,
            "up_to_date": up_to_date,
            "offline": offline,
            "query_error": lookup_error,
            "paths": paths,
            "first_on_path_is_this_binary": entries.first().is_some_and(|entry| entry.current),
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "{}",
            render_update(
                &installed,
                latest.as_deref(),
                lookup_error.as_deref(),
                &entries,
                offline,
                colorize
            )
        );
    }
    if offline {
        return Ok(0);
    }
    let needs_action = update_needs_action(&installed, latest.as_deref(), &entries);
    if !needs_action {
        eprintln!("{}", paint("[mask update] nothing to do", DIM, colorize));
        return Ok(0);
    }
    eprintln!("{}", paint("[mask update] next", DIM, colorize));
    if !entries.first().is_some_and(|entry| entry.current) {
        eprintln!("  remove or replace the copy that wins: it shadows the binary you run");
    }
    eprintln!("  cargo install mask-gateway --force        # replaces ~/.cargo/bin/mask");
    eprintln!(
        "  curl -fsSL https://mask.branchead.com/install.sh | sh   # re-run; checks SHA256SUMS"
    );
    eprintln!(
        "  sudo apt install ./mask_amd64.deb         # Debian/Ubuntu (mask_arm64.deb on ARM)"
    );
    if let Some(error) = &lookup_error {
        eprintln!("  (crates.io could not be queried: {error})");
    }
    Ok(1)
}

const CRATES_IO_API: &str = "https://crates.io/api/v1/crates/mask-gateway";

/// crates.io's policy asks for a User-Agent that names the client.
const CRATES_IO_USER_AGENT: &str = concat!(
    "mask/",
    env!("CARGO_PKG_VERSION"),
    " (update check; +https://github.com/yf-1229/mask)"
);

/// Read a version out of an update-feed response body (pure, so the failure
/// modes are unit-testable without a network).
///
/// Any answer that is not a well-formed JSON object carrying a version-shaped
/// string under `crate.max_version` (or the 1.x-era `crate.newest_version`)
/// is an error: the caller treats an error as "unknown, look closer", which is
/// the fail-closed direction — a garbage answer must never read as a valid
/// version and report "up to date".
pub fn parse_latest_version(body: &str) -> Result<String> {
    let value: Value = serde_json::from_str(body).context("update feed returned invalid JSON")?;
    let version = value
        .pointer("/crate/max_version")
        .or_else(|| value.pointer("/crate/newest_version"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("update feed answered without crate.max_version"))?;
    // The answer must be version-shaped: a leading digit after an optional
    // `v`, and nothing but digits and `.`/`-`/`+` separators. Anything else
    // (a word, an embedded newline) is refused rather than trusted.
    let candidate = version.trim_start_matches('v');
    let shaped = !candidate.is_empty()
        && candidate.starts_with(|c: char| c.is_ascii_digit())
        && candidate
            .split(['.', '-', '+'])
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    if !shaped {
        bail!("update feed answered with a malformed version string");
    }
    Ok(version.to_string())
}

/// Latest published version of the package at `url`.
///
/// `MASK_UPDATE_URL` points the default at a mirror or at a test server: the
/// response carries a version number and nothing else, so a wrong URL can only
/// produce a wrong number, never a leak. The body is read under a hard size
/// cap: the feed is network data, and a multi-megabyte answer must be refused,
/// not held in memory.
pub async fn fetch_latest_version_from(url: &str, timeout: f64) -> Result<String> {
    crate::install_crypto_provider();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs_f64(timeout.max(0.1)))
        .user_agent(CRATES_IO_USER_AGENT)
        .build()
        .context("cannot build HTTP client")?;
    let mut response = client
        .get(url)
        .header("Accept", "application/json")
        .send()
        .await
        .context("update feed unreachable")?;
    let status = response.status();
    if !status.is_success() {
        bail!("update feed returned {}", status.as_u16());
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("update feed body unreadable")?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_UPDATE_BODY_BYTES {
            bail!(
                "update feed response too large ({} bytes, limit {MAX_UPDATE_BODY_BYTES})",
                body.len()
            );
        }
    }
    let text = String::from_utf8(body).context("update feed returned invalid UTF-8")?;
    parse_latest_version(&text)
}

/// The largest update-feed response read into memory. A real crates.io answer
/// is a few kilobytes; anything past this cap is not the feed.
const MAX_UPDATE_BODY_BYTES: usize = 256 * 1024;

/// Latest published version of the package.
///
/// `MASK_UPDATE_URL` points this at a mirror or at a test server: the response
/// carries a version number and nothing else, so a wrong URL can only produce a
/// wrong number, never a leak.
async fn fetch_latest_version(timeout: f64) -> Result<String> {
    let url = std::env::var("MASK_UPDATE_URL").unwrap_or_else(|_| CRATES_IO_API.to_string());
    fetch_latest_version_from(&url, timeout).await
}

/// One line of the `mask setup --check` report.
pub struct CheckLine {
    pub label: &'static str,
    pub ok: bool,
    pub detail: String,
}

impl CheckLine {
    fn render(&self, colorize: bool) -> String {
        format!(
            "{} {:<14}{}",
            light(self.ok, colorize),
            self.label,
            self.detail
        )
    }
}

/// The doctor's report (pure). Counts, names and booleans only, and no value:
/// this panel is meant to be pasteable into an issue.
pub fn render_setup_check(path: &Path, lines: &[CheckLine], colorize: bool) -> String {
    let mut out = vec![format!(
        "mask setup --check — {}",
        paint(&path.display().to_string(), DIM, colorize)
    )];
    for line in lines {
        out.push(line.render(colorize));
    }
    let problems = lines.iter().filter(|line| !line.ok).count();
    out.push(String::new());
    out.push(if problems == 0 {
        format!(
            "{} nothing to fix — every command reads this file",
            light(true, colorize)
        )
    } else {
        format!(
            "{} {problems} thing{} to fix",
            light(false, colorize),
            if problems == 1 { "" } else { "s" }
        )
    });
    out.join("\n")
}

// --- vault workflow: setup --vault, export, restore --------------------------

/// Resolve the vault directory: `--vault-path`, else the user config
/// directory's `vault/` (mode 600, outside any checkout).
fn vault_at(path: Option<&Path>) -> crate::vault::Vault {
    match path {
        Some(path) => crate::vault::Vault::at(path),
        None => crate::vault::Vault::at(crate::vault::Vault::default_dir()),
    }
}

/// Open the vault's short unlock window for one command.
///
/// The passphrase is asked for once and then held (zeroized) until the window
/// closes or the command calls `relock`; it is not threaded through the command
/// as a local that outlives its use.
fn unlock_vault(vault: &crate::vault::Vault) -> Result<()> {
    let passphrase = prompt_passphrase("vault passphrase")?;
    vault
        .unlock(&passphrase)
        .map_err(|error| anyhow::anyhow!("{error}"))
}

/// Record the mapping table, re-opening the window if it closed while a long
/// export was running: the working copy is already written, and this table is
/// the only way back to it.
///
/// The re-prompt is honest — it opens or it re-asks, it never saves blind.
/// [`crate::vault::Vault::save`] verifies the candidate against the stored table
/// before sealing, so a typo at this single, uncompared prompt now fails here
/// with `WrongPassphrase` instead of re-keying the vault: the stored table keeps
/// the passphrase that really opens it, nothing is overwritten, and the operator
/// is told to run the export again. Failing closed is the right direction —
/// the cost is one repeated export, not an unrecoverable mapping table.
fn save_to_vault(vault: &crate::vault::Vault, table: &crate::vault::VaultTable) -> Result<()> {
    match vault.save(None, table) {
        Ok(()) => Ok(()),
        Err(crate::vault::VaultError::Relocked { .. }) => {
            unlock_vault(vault)?;
            match vault.save(None, table) {
                Ok(()) => Ok(()),
                Err(crate::vault::VaultError::WrongPassphrase { remaining }) => {
                    Err(anyhow::anyhow!(
                        "that passphrase does not open the vault ({remaining} attempt(s) left), so \
                         nothing was overwritten: the vault still holds the passphrase it had \
                         before. The working copy is written but not recorded — run the export \
                         again with the right passphrase"
                    ))
                }
                Err(error) => Err(anyhow::anyhow!("{error}")),
            }
        }
        Err(error) => Err(anyhow::anyhow!("{error}")),
    }
}

/// Read a passphrase from the controlling terminal.
///
/// There is deliberately no flag, environment variable or file form: a
/// passphrase that can arrive from anything but a human's keyboard can arrive
/// from an agent's script, and this is the one secret that keeps the mapping
/// table a human's alone. A non-terminal therefore fails instead of falling
/// back to stdin.
#[cfg(unix)]
fn prompt_passphrase(label: &str) -> Result<String> {
    use std::io::{BufRead, Write};

    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context(
            "the passphrase is typed on a terminal only (no flag, environment variable or file form)",
        )?;
    let mut out = tty
        .try_clone()
        .context("cannot open the terminal for the passphrase")?;
    let mut reader = std::io::BufReader::new(tty);
    write!(out, "{label}: ")?;
    out.flush()?;
    let guard = EchoGuard::disable(out.try_clone()?)?;
    let mut line = String::new();
    let read = reader.read_line(&mut line);
    drop(guard);
    writeln!(out)?;
    out.flush()?;
    read.context("cannot read the passphrase")?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// The same prompt where there is no `/dev/tty` to open.
///
/// The terminal check is stdin's and echo stays on — both stated in the README.
/// Every other property (no flag, environment variable or file form) holds.
#[cfg(not(unix))]
fn prompt_passphrase(label: &str) -> Result<String> {
    use std::io::{BufRead, IsTerminal, Write};

    if !std::io::stdin().is_terminal() {
        bail!(
            "the passphrase is typed on a terminal only (no flag, environment variable \
             or file form)"
        );
    }
    let mut out = std::io::stderr();
    write!(out, "{label}: ")?;
    out.flush()?;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("cannot read the passphrase")?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// Turn terminal echo off while a passphrase is typed, and back on however
/// this scope ends (including a read error).
///
/// The helper is addressed by absolute path (`/bin/stty` or `/usr/bin/stty`)
/// and only when it is a regular file no group or other account can write.
/// Resolving `stty` through `PATH` — the obvious spelling — meant a directory
/// the operator's environment puts first (a checkout's `.venv/bin`, a project
/// `bin/`, a shim) could hold a program named `stty` that runs as the operator,
/// inherits the open terminal and reads the passphrase that is typed next.
///
/// Failing to turn echo off is a refusal, not a fallback: reading a passphrase
/// that is about to be displayed is worse than not asking for it.
///
/// Unix only, like the terminal it configures: the platform without `/dev/tty`
/// reads with echo on and needs no guard.
#[cfg(unix)]
struct EchoGuard {
    tty: std::fs::File,
    disabled: bool,
}

/// Absolute candidates for the terminal helper, in order. Never `PATH`.
#[cfg(unix)]
const STTY_CANDIDATES: &[&str] = &["/bin/stty", "/usr/bin/stty"];

/// The first trusted `stty`, or `None` when there is none to trust.
#[cfg(unix)]
fn trusted_stty() -> Option<&'static std::path::Path> {
    use std::os::unix::fs::PermissionsExt;

    STTY_CANDIDATES.iter().find_map(|candidate| {
        let path = std::path::Path::new(candidate);
        let metadata = std::fs::metadata(path).ok()?;
        if !metadata.is_file() {
            return None;
        }
        // Group- or world-writable means someone other than an administrator
        // can replace it, and this helper holds the terminal while a secret is
        // typed.
        (metadata.permissions().mode() & 0o022 == 0).then_some(path)
    })
}

#[cfg(unix)]
impl EchoGuard {
    fn disable(tty: std::fs::File) -> Result<Self> {
        let path = trusted_stty().ok_or_else(|| {
            anyhow::anyhow!(
                "cannot find a trusted `stty` (/bin/stty or /usr/bin/stty, not group- or \
                 world-writable) to turn terminal echo off, and typing a passphrase that \
                 would be displayed is worse than not asking for it"
            )
        })?;
        let clone = tty.try_clone().context("cannot use the terminal")?;
        let disabled = std::process::Command::new(path)
            .arg("-echo")
            .stdin(std::process::Stdio::from(clone))
            .status()
            .is_ok_and(|status| status.success());
        if !disabled {
            bail!(
                "cannot turn terminal echo off ({} -echo failed), so the passphrase would be \
                 displayed: refusing to ask for it",
                path.display()
            );
        }
        Ok(EchoGuard {
            tty,
            disabled: true,
        })
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if !self.disabled {
            return;
        }
        let Some(path) = trusted_stty() else {
            return;
        };
        if let Ok(clone) = self.tty.try_clone() {
            let _ = std::process::Command::new(path)
                .arg("echo")
                .stdin(std::process::Stdio::from(clone))
                .status();
        }
    }
}

fn cmd_setup_vault(
    dir: Option<&Path>,
    import: Option<&Path>,
    allow_agent_host: bool,
    colorize: bool,
) -> Result<i32> {
    // The vault holds the re-identification key, so creating it is a human's
    // action: one process, one passphrase, one sealed table.
    refuse_agent_host("create the vault", &Config::from_env()?, allow_agent_host)?;
    let vault = vault_at(dir);
    // One advisory lock for the whole command, taken at the first moment a
    // vault read or write is about to happen and held to the end (flock is
    // per open file description, so taking it twice in one process would
    // deadlock against itself). Taking it only after the prompts keeps an
    // aborted setup (passphrases differ) from creating the vault directory.
    let mut lock_guard = None;
    let mut passphrase = None;
    if vault.exists() {
        eprintln!(
            "{}",
            paint(
                &format!(
                    "[mask setup] a vault already exists at {} (setup never overwrites it)",
                    vault.dir().display()
                ),
                DIM,
                colorize
            )
        );
    } else {
        let first = prompt_passphrase("new vault passphrase")?;
        let again = prompt_passphrase("repeat the vault passphrase")?;
        if first != again {
            eprintln!("error: the passphrases differ — nothing was written");
            return Ok(1);
        }
        if first.chars().count() < 12 {
            eprintln!(
                "{}",
                paint(
                    "warning: a short passphrase is the weakest part of the offline-attack \
                     boundary (there is no recovery: a lost passphrase loses the vault)",
                    YELLOW,
                    colorize
                )
            );
        }
        lock_guard = Some(match vault.lock() {
            Ok(lock) => lock,
            Err(error) => {
                eprintln!("error: {error}");
                return Ok(1);
            }
        });
        // Re-check inside the lock: two concurrent setups could both have
        // passed the check above, and `create` must never discard a table
        // another run sealed while this one was waiting.
        if vault.exists() {
            eprintln!(
                "error: a vault appeared at {} while this setup was waiting — nothing was \
                 overwritten; run the import against it explicitly if that is what you want",
                vault.dir().display()
            );
            return Ok(1);
        }
        match vault.create(Some(&first)) {
            Ok(()) => eprintln!(
                "{}",
                paint(
                    &format!("[mask setup] vault created at {}", vault.dir().display()),
                    GREEN,
                    colorize
                )
            ),
            Err(error) => {
                eprintln!("error: {error}");
                return Ok(1);
            }
        }
        passphrase = Some(first);
    }
    if let Some(src) = import {
        let passphrase = match passphrase {
            Some(passphrase) => passphrase,
            None => prompt_passphrase("vault passphrase")?,
        };
        if let Err(error) = vault.unlock(&passphrase) {
            eprintln!("error: {error}");
            return Ok(1);
        }
        // One lock per command (flock is per open file description, so a
        // second take in the same process would deadlock against the first):
        // the fresh path above already holds it; only an existing vault takes
        // it here, before the first read of the table.
        let _import_lock = if lock_guard.is_none() {
            Some(match vault.lock() {
                Ok(lock) => lock,
                Err(error) => {
                    eprintln!("error: {error}");
                    return Ok(1);
                }
            })
        } else {
            None
        };
        let table = match vault.open(None) {
            Ok(table) => table,
            Err(error) => {
                eprintln!("error: {error}");
                return Ok(1);
            }
        };
        match vault.import_originals(None, src) {
            Ok(entries) => {
                eprintln!(
                    "{}",
                    paint(
                        &format!(
                            "[mask setup] sealed {} file(s) from {} ({} record(s) in the table)",
                            entries.len(),
                            src.display(),
                            table.records.len()
                        ),
                        DIM,
                        colorize
                    )
                );
                eprintln!(
                    "{}",
                    paint(
                        "[mask setup] the plaintext was not deleted — removing it is your call",
                        DIM,
                        colorize
                    )
                );
            }
            Err(error) => {
                eprintln!("error: {error}");
                return Ok(1);
            }
        }
    }
    eprintln!(
        "{}",
        paint(
            "next: `mask <src> <dst>` exports a masked working copy; `mask restore FILE` resolves it",
            DIM,
            colorize
        )
    );
    Ok(0)
}

fn cmd_export(
    src: &Path,
    dst: &Path,
    flags: &QuickFlags,
    config: &Config,
    interactive: bool,
    colorize: bool,
) -> Result<i32> {
    refuse_agent_host(
        "export a masked working copy",
        config,
        flags.allow_agent_host,
    )?;
    let vault = vault_at(flags.vault_path.as_deref());
    if !vault.exists() {
        eprintln!("error: no vault at {}", vault.dir().display());
        eprintln!(
            "hint: create one with `mask setup --vault` (or name the directory with \
             --vault-path) — the export records its mapping there, so `mask restore` \
             can resolve it later"
        );
        return Ok(1);
    }
    unlock_vault(&vault)?;
    // The advisory lock, held from before the first read of the table until
    // after the last write: two exports that both read the table before either
    // saves could rebind one token to the other run's value and silently drop
    // bindings — a later restore would emit the wrong person's real value.
    // The wait is bounded, so a concurrent run refuses with `Busy` instead of
    // interleaving (see `Vault::lock_waiting`).
    let _lock = match vault.lock() {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("error: {error}");
            return Ok(1);
        }
    };
    let mut table = match vault.open(None) {
        Ok(table) => table,
        Err(error) => {
            eprintln!("error: {error}");
            return Ok(1);
        }
    };
    let mut session = session_for(config, interactive)?;
    // Allocate this export's ids against the vault, not against a fresh
    // shuffle: every binding the vault already holds is imported first, so an id
    // it owns is never handed to a different value and the copy we are about to
    // write stays restorable. A vault that fills the id space fails the export
    // instead of reusing a bound id.
    if let Err(clash) = crate::export::bind_against_vault(&mut session, &table) {
        eprintln!("error: {clash}");
        eprintln!(
            "hint: the vault's own table is inconsistent; nothing was exported. The export \
             refuses rather than write a copy that could restore to the wrong person"
        );
        return Ok(1);
    }
    let options = crate::export::ExportOptions {
        copy_unknown: flags.copy_unknown,
        force: flags.force,
        ocr_models: config.ocr_models.as_deref(),
        ocr_engine: None,
    };
    let report = match crate::export::export_tree(&mut session, src, dst, &options) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("error: {error:#}");
            return Ok(1);
        }
    };

    // Merge the new bindings into the vault. An existing token never rebinds,
    // and a clash is fatal rather than "keep the older value": the working copy
    // on disk already carries the new meaning, so keeping the old value is what
    // makes a later restore emit the wrong person's real value.
    let added = match crate::export::merge_into_vault(&mut table, &session) {
        Ok(added) => added,
        Err(clash) => {
            eprintln!("error: {clash}");
            eprintln!(
                "error: the copy at {} is not restorable — the vault was not modified. Do not use \
                 it: run the export again into a fresh destination",
                dst.display()
            );
            return Ok(1);
        }
    };
    if let Err(error) = save_to_vault(&vault, &table) {
        eprintln!(
            "error: the working copy is written but the vault could not record it: {error:#}"
        );
        return Ok(1);
    }
    vault.relock();

    render_export_report(&report, added, table.records.len(), dst, colorize);
    if let Some(line) = judge_line(&session.judge_stats(), colorize) {
        eprintln!("{line}");
    }
    if flags.strict && !report.is_clean() {
        eprintln!(
            "{}",
            paint(
                "[mask export] --strict: a likely miss was found — register the term before sharing",
                YELLOW,
                colorize
            )
        );
        return Ok(1);
    }
    Ok(0)
}

fn render_export_report(
    report: &crate::export::ExportReport,
    added: usize,
    vault_records: usize,
    dst: &Path,
    colorize: bool,
) {
    eprintln!(
        "{}",
        paint(
            &format!(
                "[mask export] {} masked, {} excluded, {} copied verbatim → {}",
                report.masked.len(),
                report.excluded.len(),
                report.copied_unknown.len(),
                dst.display()
            ),
            DIM,
            colorize
        )
    );
    for excluded in &report.excluded {
        eprintln!("  excluded {} — {}", excluded.path, excluded.reason);
    }
    for copied in &report.copied_unknown {
        eprintln!("  {copied} copied verbatim --copy-unknown — its contents were never examined");
    }
    for (path, lines) in crate::export::group_suspicions(&report.suspicions) {
        let numbers: Vec<String> = lines.iter().map(usize::to_string).collect();
        eprintln!(
            "  {} likely miss(es) at line {} — a name this lexicon did not know?",
            path,
            numbers.join(", ")
        );
    }
    eprintln!(
        "{}",
        paint(
            &format!(
                "[mask export] vault: {added} new binding(s), {vault_records} record(s) total \
                 (a token the vault already held keeps its value; a clash would have failed this \
                 export)"
            ),
            DIM,
            colorize
        )
    );
    eprintln!(
        "{}",
        paint(
            "[mask export] the source tree was not modified; `mask restore FILE` resolves \
             the pseudonyms (a human's terminal, the vault passphrase)",
            DIM,
            colorize
        )
    );
}

struct RestoreOptions {
    file: Option<PathBuf>,
    original: Option<String>,
    out: Option<PathBuf>,
    vault_path: Option<PathBuf>,
    allow_agent_host: bool,
}

fn cmd_restore(opts: RestoreOptions, config: &Config, colorize: bool) -> Result<i32> {
    // The `--out` destination is vetted before anything else — before the
    // agent-host gate, before the passphrase prompt, before the vault is
    // locked or read: a conflicting destination must fail without producing,
    // or asking for, anything. The check is a pure path comparison and its
    // error names only the paths the caller put on the command line, so
    // running it first discloses nothing.
    if let Some(out) = opts.out.as_deref() {
        restore_out_conflict(opts.file.as_deref(), out)?;
    }
    // Restoring is the human's side of the vault: it produces the values
    // themselves, so it belongs to a human's terminal.
    refuse_agent_host("restore the mapping table", config, opts.allow_agent_host)?;
    let vault = vault_at(opts.vault_path.as_deref());
    if !vault.exists() {
        eprintln!("error: no vault at {}", vault.dir().display());
        eprintln!("hint: create one with `mask setup --vault`");
        return Ok(1);
    }
    unlock_vault(&vault)?;
    // The same advisory lock as the export: a restore reads the table (and a
    // wrong passphrase writes the attempt counter), and it must not interleave
    // with another command's read-modify-write.
    let _lock = match vault.lock() {
        Ok(lock) => lock,
        Err(error) => {
            eprintln!("error: {error}");
            return Ok(1);
        }
    };
    if let Some(name) = opts.original.as_deref() {
        let bytes = match vault.open_original(None, name) {
            Ok(bytes) => bytes,
            Err(error) => {
                eprintln!("error: {error}");
                return Ok(1);
            }
        };
        match &opts.out {
            Some(path) => write_bytes_atomic(path, &bytes, 0o600)?,
            None => {
                use std::io::Write;
                std::io::stdout().write_all(&bytes)?;
            }
        }
        eprintln!(
            "{}",
            paint(
                &format!("[mask restore] {name} — {} byte(s)", bytes.len()),
                DIM,
                colorize
            )
        );
        vault.relock();
        return Ok(0);
    }

    let text = match &opts.file {
        Some(path) if path.to_str() != Some("-") => std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?,
        _ => match read_stdin_text() {
            Some(text) => text,
            None => {
                eprintln!("error: no input: name a masked file or pipe the text");
                return Ok(2);
            }
        },
    };
    let table = match vault.open(None) {
        Ok(table) => table,
        Err(error) => {
            eprintln!("error: {error}");
            return Ok(1);
        }
    };
    vault.relock();
    let mut map = crate::replace::PseudonymMap::with_capacity(table.records.len().max(1) as u32);
    let mut invalid = 0usize;
    for record in &table.records {
        if map.import_record(&record.token, &record.value, record.occurrences)
            == crate::replace::ImportStatus::Invalid
        {
            invalid += 1;
        }
    }
    let restored = crate::restore::restore(&text, &map);
    match &opts.out {
        Some(path) => write_file_atomic(path, &restored.text, 0o600)?,
        // The terminal is an executing sink and the restored text carries every
        // byte of the file being restored — a working copy an agent or model
        // edited — so it is escaped like the other document-text sinks
        // (`crate::terminal`). The `-o` file write above stays byte-exact.
        None => println!("{}", crate::terminal::escape(&restored.text)),
    }
    eprintln!(
        "{}",
        paint(
            &format!(
                "[mask restore] {} token(s) resolved, {} unresolved, {} record(s) in the vault{}",
                restored.restored,
                restored.unresolved_tokens.len(),
                table.records.len(),
                if invalid > 0 {
                    format!(", {invalid} unusable record(s) skipped")
                } else {
                    String::new()
                }
            ),
            DIM,
            colorize
        )
    );
    for warning in &restored.warnings {
        // A warning embeds the unresolved fragment verbatim — bytes of the
        // file being restored — so it is escaped like the restored text
        // (the run-4 finding restore-unescaped-fragment-terminal-injection:
        // a fragment carrying ESC/BEL used to reach the terminal raw).
        eprintln!("warning: {}", crate::terminal::escape(warning));
    }
    Ok(0)
}

fn cmd_setup_check(config: Option<&Path>, colorize: bool) -> Result<i32> {
    let resolved = match Config::resolve_path(config) {
        Ok(resolved) => resolved,
        Err(error) => {
            eprintln!("error: {error:#}");
            return Ok(1);
        }
    };
    let Some(path) = resolved else {
        eprintln!(
            "error: no config found (checked --config, $MASK_CONFIG and the config directory; \
             a config in the working directory is refused, not read)"
        );
        eprintln!("hint: run `mask setup` from your own terminal to write one");
        return Ok(1);
    };
    let loaded = match Config::load(config) {
        Ok(config) => config,
        Err(error) => {
            let lines = [CheckLine {
                label: "parses",
                ok: false,
                detail: format!("{error:#}"),
            }];
            println!("{}", render_setup_check(&path, &lines, colorize));
            return Ok(1);
        }
    };
    let mut lines: Vec<CheckLine> = vec![CheckLine {
        label: "file",
        ok: true,
        detail: file_mode_detail(&path),
    }];
    lines.push(dictionary_check_line(&loaded));
    lines.push(masking_check_line(&loaded));
    lines.push(judge_check_line(&loaded, colorize));
    lines.push(images_check_line(&loaded));
    lines.push(CheckLine {
        label: "proxy env",
        ok: true,
        detail: proxy_env_summary(colorize),
    });
    let mut overrides: Vec<String> = std::env::vars()
        .map(|(name, _)| name)
        .filter(|name| name.starts_with("MASK_") && name != "MASK_CONFIG")
        .collect();
    overrides.sort_unstable();
    lines.push(CheckLine {
        label: "env",
        ok: true,
        detail: if overrides.is_empty() {
            "no MASK_* override in this shell".to_string()
        } else {
            format!("{} override the file: (names only)", overrides.join(", "))
        },
    });
    println!("{}", render_setup_check(&path, &lines, colorize));
    Ok(if lines.iter().all(|line| line.ok) {
        0
    } else {
        1
    })
}

fn file_mode_detail(path: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::metadata(path) {
            Ok(metadata) => {
                let mode = metadata.permissions().mode() & 0o777;
                if mode & 0o077 == 0 {
                    format!("mode {mode:o} — owner only")
                } else {
                    format!("mode {mode:o} — readable beyond its owner; chmod 600 it")
                }
            }
            Err(_) => "cannot stat".to_string(),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        "no unix mode on this platform; the file's ACL decides".to_string()
    }
}

fn dictionary_check_line(config: &Config) -> CheckLine {
    let Some(path) = config.dictionary_path.as_deref() else {
        return CheckLine {
            label: "dictionary",
            ok: true,
            detail: "not configured — rules and the built-in name detector only".to_string(),
        };
    };
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let (_, report) = UserDictionary::parse_report(&text);
            CheckLine {
                label: "dictionary",
                ok: report.skipped == 0,
                detail: format!(
                    "{} — {} term{}, {} skipped line{}",
                    path.display(),
                    report.terms,
                    if report.terms == 1 { "" } else { "s" },
                    report.skipped,
                    if report.skipped == 1 { "" } else { "s" }
                ),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => CheckLine {
            label: "dictionary",
            ok: false,
            detail: format!("{} not found — nothing registered yet", path.display()),
        },
        Err(error) => CheckLine {
            label: "dictionary",
            ok: false,
            detail: format!("{} cannot be read ({})", path.display(), error.kind()),
        },
    }
}

/// The "does masking actually work here?" line of the doctor.
///
/// It runs the real detector on the fixed sample, so the answer is a
/// demonstration rather than a reading of settings.
fn masking_check_line(config: &Config) -> CheckLine {
    match masking_canary(config) {
        Ok((masked, entities)) => CheckLine {
            label: "masking",
            ok: true,
            detail: format!("works — sample → 「{masked}」  ({entities} entities, no network)"),
        },
        Err(error) => CheckLine {
            label: "masking",
            ok: false,
            detail: format!("not verified: {error:#}"),
        },
    }
}

/// The judge's line of the doctor: configured, reachable, and on this machine.
///
/// The probe sends one synthetic candidate (`山田太郎`) — nothing of the
/// operator's — so "reachable" is a real answer rather than a reading of the
/// endpoint string.
fn judge_check_line(config: &Config, _colorize: bool) -> CheckLine {
    if !config.judge.is_configured() {
        return CheckLine {
            label: "judge",
            ok: true,
            detail: "not configured — ambiguous candidates are masked and reported".to_string(),
        };
    }
    let Some(judge) = config.judge.build() else {
        return CheckLine {
            label: "judge",
            ok: false,
            detail: "configured but could not be built".to_string(),
        };
    };
    let candidate = Candidate {
        text: "山田太郎",
        kind: EntityType::Person,
        claim: Claim::LexiconName,
        context: "（setup --check の疎通確認）山田太郎さん",
    };
    match judge.probe(&candidate) {
        Ok(()) => CheckLine {
            label: "judge",
            ok: true,
            detail: format!(
                "reachable — answered {}{}{}",
                judge.verdict(&candidate).as_str(),
                if config.judge.allow_remote {
                    " (allow_remote: candidates leave this machine)"
                } else {
                    " (local only)"
                },
                match &config.judge.model {
                    Some(model) => format!(", model {model}"),
                    None => String::new(),
                }
            ),
        },
        Err(error) => CheckLine {
            label: "judge",
            ok: false,
            detail: format!("{error} — ambiguous candidates are masked instead (fail-closed)"),
        },
    }
}

fn images_check_line(config: &Config) -> CheckLine {
    #[cfg(feature = "ocr")]
    {
        use crate::images::pp_ocr::resolve_model_dir;
        match resolve_model_dir(config.ocr_models.as_deref()) {
            Some(dir) if dir.is_dir() => CheckLine {
                label: "images",
                ok: true,
                detail: format!(
                    "OCR text is masked and pixels are never copied — model directory {}",
                    dir.display()
                ),
            },
            _ => CheckLine {
                label: "images",
                ok: true,
                detail: "no model directory — images are excluded, pixels are never copied"
                    .to_string(),
            },
        }
    }
    #[cfg(not(feature = "ocr"))]
    {
        let _ = config;
        CheckLine {
            label: "images",
            ok: true,
            detail:
                "this build has no `ocr` feature — images are excluded, pixels are never copied"
                    .to_string(),
        }
    }
}

/// Which proxy variables are set — names only. A proxy URL can carry
/// credentials, and reqwest reads these straight from the environment.
fn proxy_env_summary(colorize: bool) -> String {
    let set: Vec<&str> = PROXY_VARIABLES
        .iter()
        .copied()
        .filter(|name| std::env::var(name).is_ok_and(|value| !value.trim().is_empty()))
        .collect();
    if set.is_empty() {
        paint("none set (outbound calls go direct)", DIM, colorize)
    } else {
        let unset: Vec<&str> = PROXY_VARIABLES
            .iter()
            .copied()
            .filter(|name| !set.contains(name))
            .collect();
        format!(
            "{} set{} — reqwest honours them",
            set.join(", "),
            if unset.is_empty() {
                String::new()
            } else {
                format!(" (unset: {})", unset.join(", "))
            }
        )
    }
}

/// The scaffold `mask setup` writes. Every non-default in here is a deliberate
/// fail-closed choice, and the file says which is which. No secret is written:
/// there is no upstream key and no token any more.
fn setup_config_text(dictionary: &Path) -> String {
    format!(
        "\
# mask configuration — written by `mask setup`
#
# There is no upstream key here: mask 2.0 does not relay traffic. This file says
# where your dictionary is and, optionally, which local AI checks the ambiguous
# candidates. `mask setup --check` re-reads it without printing a value.
#
# Environment variables override this file; mask.toml.example lists them all.

[mask]
use_ner = true                   # built-in name detection, no model download
dictionary = {dictionary}
# ocr_models = \"~/.config/mask/ocr-models\"   # only for builds with --features ocr

[session]
capacity = 256                   # entities one command can bind before it refuses more

# [judge]
# A local, OpenAI-compatible endpoint that gives a second opinion on the
# candidates no rule could settle. Loopback only, unless you record
# allow_remote = true: the candidates carry the real values.
# endpoint = \"http://127.0.0.1:11434/v1\"
# model = \"qwen2.5:7b\"
# command = [\"my-local-judge\", \"--one-shot\"]   # or any local CLI, one verdict per call
# timeout_seconds = 10
# context_chars = 64
# allow_remote = false
",
        dictionary = toml_string(&dictionary.display().to_string()),
    )
}

fn toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The echo helper used to be `Command::new("stty")`, so a directory earlier
    /// on `PATH` could hold a program of that name and read the passphrase that
    /// is typed next. It is addressed by absolute path now, and only when no
    /// unprivileged account can replace it.
    #[cfg(unix)]
    #[test]
    fn the_echo_helper_is_never_resolved_through_path() {
        use std::os::unix::fs::PermissionsExt;

        for candidate in STTY_CANDIDATES {
            assert!(candidate.starts_with('/'), "{candidate}");
        }
        if let Some(path) = trusted_stty() {
            assert!(path.is_absolute(), "{}", path.display());
            let mode = std::fs::metadata(path).expect("stat").permissions().mode() & 0o777;
            assert_eq!(mode & 0o022, 0, "{} is writable by others", path.display());
        }
    }

    #[test]
    fn the_update_panel_escapes_externally_sourced_strings() {
        // The feed's version string and the versions reported by other
        // binaries on PATH are external data: they must reach the terminal
        // escaped (the run-4 finding
        // mask-update-feed-string-unescaped-to-terminal).
        let hostile = "9.9.9\u{1b}[31m\u{7}";
        let entries = vec![PathEntry {
            path: PathBuf::from("/tmp/mask"),
            version: Some(format!("2.0.0{hostile}")),
            current: true,
        }];
        let with_feed = render_update("2.0.0", Some(hostile), None, &entries, false, false);
        assert!(
            !with_feed.contains('\u{1b}') && !with_feed.contains('\u{7}'),
            "{with_feed:?}"
        );
        let with_error = render_update(
            "2.0.0",
            None,
            Some("boom\u{1b}[2J\u{7}"),
            &entries,
            false,
            false,
        );
        assert!(
            !with_error.contains('\u{1b}') && !with_error.contains('\u{7}'),
            "{with_error:?}"
        );
        // Legitimate version strings render unchanged.
        let clean = render_update("2.0.0", Some("2.0.1"), None, &[], false, false);
        assert!(clean.contains("2.0.1"), "{clean}");
        assert!(clean.contains("— behind"), "{clean}");
    }

    fn args(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn quick_flags_are_read_from_the_tail() {
        let (input, flags) =
            parse_quick_args(&args(&["notes.md", "--force", "--strict"])).expect("parses");
        assert_eq!(input, args(&["notes.md"]));
        assert!(flags.force && flags.strict);
        assert!(!flags.stdout && !flags.copy_unknown);
    }

    #[test]
    fn the_vault_path_is_a_quick_flag_with_a_value() {
        let (input, flags) =
            parse_quick_args(&args(&["raw/", "work/", "--vault-path", "/tmp/vault"]))
                .expect("parses");
        assert_eq!(input, args(&["raw/", "work/"]));
        assert_eq!(flags.vault_path, Some(PathBuf::from("/tmp/vault")));
    }

    #[test]
    fn a_quick_flag_that_needs_a_value_says_so() {
        let error = parse_quick_args(&args(&["raw/", "work/", "--vault-path"]))
            .expect_err("refuses a missing value");
        assert!(error.contains("--vault-path needs a directory"), "{error}");
    }

    #[test]
    fn an_unknown_quick_flag_is_refused() {
        let error = parse_quick_args(&args(&["notes.md", "--nope"])).expect_err("refuses");
        assert!(error.contains("unknown option --nope"), "{error}");
    }

    /// `mask restore -o` writes the real values, so its temp entry must not be
    /// reachable in advance: the name carries 16 random bytes and the file is
    /// created exclusively, which refuses both an existing file and a planted
    /// symlink. The mode is set on the created handle and checked with `fstat`.
    #[cfg(unix)]
    #[test]
    fn the_atomic_write_plants_nothing_and_commits_the_requested_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mask-cli-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("creates");
        let out = dir.join("restored.txt");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "planted\n").expect("writes");
        // The pre-fix temp name was `.<name>.<pid>.tmp`: plant a symlink there.
        let old_name = dir.join(format!(".restored.txt.{}.tmp", std::process::id()));
        std::os::unix::fs::symlink(&victim, &old_name).expect("plants");

        write_bytes_atomic(&out, "山田太郎\n".as_bytes(), 0o600).expect("writes");

        assert_eq!(std::fs::read_to_string(&out).unwrap(), "山田太郎\n");
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "planted\n",
            "the planted symlink must not receive the restored value"
        );
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the restored plaintext is owner-only");

        // Only the planted entry is left: our own temp was renamed, not orphaned.
        let mut temps: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        temps.sort();
        let mut expected = vec![format!(".restored.txt.{}.tmp", std::process::id())];
        expected.sort();
        assert_eq!(temps, expected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The mode half of the same contract: a destination that already exists
    /// with a loose mode is replaced by an owner-only file, not inherited from.
    #[cfg(unix)]
    #[test]
    fn the_atomic_write_replaces_a_loose_mode_instead_of_inheriting_it() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mask-cli-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("creates");
        let out = dir.join("restored.txt");
        std::fs::write(&out, "old\n").expect("writes");
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o666)).expect("chmod");

        write_bytes_atomic(&out, b"new\n", 0o600).expect("writes");
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "new\n");
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "a pre-existing 0666 file must not survive");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_agent_override_is_a_quick_flag_too() {
        let (_input, flags) =
            parse_quick_args(&args(&["raw/", "work/", "--allow-agent-host"])).expect("parses");
        assert!(flags.allow_agent_host);
    }

    #[test]
    fn a_removed_subcommand_is_recognized_by_name() {
        let names: Vec<&str> = REMOVED_COMMANDS.iter().map(|(name, _)| *name).collect();
        for gone in ["serve", "chat", "status", "session"] {
            assert!(names.contains(&gone), "{gone} should be in the removal map");
        }
    }
}
