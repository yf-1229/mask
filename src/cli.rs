//! Shell entrance: the `mask` command.
//!
//! The gateway is the machine's entrance (agents arrive via the proxy); the CLI
//! is the human's entrance from the shell:
//!
//! ```text
//! mask setup          # write a config the first time (a human's terminal)
//! mask setup --vault  # create the vault the export records its mapping in
//! mask FILE           # quick mask: FILE → FILE_masked, one way
//! mask RAW/ WORK/     # cp-shaped export: WORK/ gets masked files only
//! mask restore FILE   # resolve the pseudonyms from the vault (a human's terminal)
//! mask '...'          # quick mask a string, same contract as `mask check`
//! mask check '...'    # dry-run: what would be masked, no network, no LLM
//! mask audit FILE     # dry-run over files, plus likely-miss line numbers
//! mask chat '...'     # one prompt, through the gateway, restored answer
//! mask status         # reliability indicator panel of a running gateway
//! mask session        # what this session masked (hashes by default)
//! mask dict add ...   # register a term; a running gateway picks it up live
//! mask update         # is this binary the newest one, and what on PATH wins?
//! mask serve          # start the gateway
//! ```
//!
//! Output discipline: masked/checked text goes to stdout so it can be piped;
//! indicators go to stderr so pipes stay clean; exit status is 0 even when PII
//! is detected (detection is the tool working, not failing).

use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use crate::detect::dictionary::{append_or_update, AddOutcome, ParseReport, UserDictionary};
use crate::detect::suspect::{scan as scan_suspicions, Suspicion};
use crate::detect::Explanation;
use crate::gateway::config::GatewayConfig;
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

#[derive(Parser, Debug)]
#[command(
    name = "mask",
    version,
    about = "mask — PII pseudonymization: shell entrance to the mask gateway",
    // Quick mask is the fallback: a first token that is not one of the
    // subcommands below becomes `INPUT` (`mask notes.md`, `mask '090-…'`). A
    // token that *is* a subcommand name always wins, so the existing commands
    // keep their meaning; a file called `check` is masked by naming it
    // `./check`, which is not a subcommand.
    after_help = "Quick mask (no subcommand):\n  mask notes.md          # notes_masked.md next to it, one way\n  mask '090-1234-5678'   # masked text on stdout, like `mask check`\n  mask < notes.md        # stdin; --force overwrites, --stdout prints\n  mask RAW/ WORK/        # cp-shaped export of a masked working copy (needs a vault)"
)]
struct Cli {
    /// path to mask.toml (default: $MASK_CONFIG or ./mask.toml)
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

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// dry-run mask: show what would be pseudonymized (no network)
    Check {
        /// text to check (or pipe via stdin)
        text: Vec<String>,
        /// print the rule that accepted each span and the raw detected values
        /// to stderr (local opt-in; the gateway never prints raw values)
        #[arg(long)]
        explain: bool,
        /// replace the human indicator panel on stderr with one JSON line
        /// (counts only, never values) — the contract `mask-guard` parses
        #[arg(long)]
        json: bool,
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
    /// one prompt through the gateway; the answer is restored PII
    Chat {
        /// prompt (or pipe via stdin)
        text: Vec<String>,
        /// model for the upstream
        #[arg(long, default_value = "gpt-4o-mini")]
        model: String,
        /// gateway base URL (default: config server host/port)
        #[arg(long)]
        url: Option<String>,
        #[arg(long, default_value_t = 120.0)]
        timeout: f64,
    },
    /// register a term, list terms, or validate the dictionary file
    Dict {
        #[command(subcommand)]
        action: DictAction,
    },
    /// reliability indicator panel of the running gateway
    Status {
        /// gateway base URL (default: config server host/port)
        #[arg(long)]
        url: Option<String>,
        #[arg(long, default_value_t = 5.0)]
        timeout: f64,
        /// raw /status JSON
        #[arg(long)]
        json: bool,
    },
    /// what this session has masked (reads the gateway's live table)
    Session {
        /// gateway base URL (default: config server host/port)
        #[arg(long)]
        url: Option<String>,
        #[arg(long, default_value_t = 5.0)]
        timeout: f64,
        /// raw /admin/session JSON (jq-friendly)
        #[arg(long)]
        json: bool,
        /// do not truncate long tokens/values
        #[arg(long)]
        full: bool,
        /// print raw values instead of sha256 prefixes (stdout only)
        #[arg(long)]
        values: bool,
        /// operator token printed on the gateway's terminal
        #[arg(long)]
        admin_token: Option<String>,
    },
    /// write a config the first time, or validate the one you have
    Setup {
        /// validate the config as it stands (a doctor); writes nothing
        #[arg(long, conflicts_with = "print_env")]
        check: bool,
        /// overwrite an existing config (its upstream key and token are kept)
        #[arg(long)]
        force: bool,
        /// print harness export lines to stdout (copy-paste; nothing is edited)
        #[arg(long = "print-env")]
        print_env: bool,
        /// upstream base URL to write into a new config
        #[arg(long)]
        upstream: Option<String>,
        /// write the config even though this shell belongs to an AI agent
        #[arg(long)]
        allow_agent_host: bool,
        /// do not ask for the upstream values; write the scaffold with an
        /// empty key (a pipe, CI, or a key supplied by the environment)
        #[arg(long)]
        no_prompt: bool,
        /// set up the vault that `mask <src> <dst>` records its mapping in
        #[arg(
            long,
            conflicts_with_all = ["check", "print_env", "upstream", "no_prompt"]
        )]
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
        #[arg(long)]
        allow_agent_host: bool,
    },
    /// start the gateway (same as `mask-server`)
    #[command(alias = "server")]
    Serve {
        #[arg(long, default_value = "info")]
        log_level: String,
        /// bind address (overrides config/env)
        #[arg(long)]
        host: Option<String>,
        /// port (overrides config/env)
        #[arg(long)]
        port: Option<u16>,
        /// start the gateway even though this shell belongs to an AI agent
        #[arg(long)]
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
    match cli.command.take() {
        Some(Command::Serve {
            log_level,
            host,
            port,
            allow_agent_host,
        }) => {
            init_tracing(&log_level);
            let mut config = GatewayConfig::load(cli.config.as_deref())?;
            if let Some(host) = host {
                config.host = host;
            }
            if let Some(port) = port {
                config.port = port;
            }
            refuse_agent_host(&config, allow_agent_host)?;
            crate::gateway::serve(config).await?;
            Ok(0)
        }
        // `setup` runs before a config exists on purpose, so it resolves its
        // own target path instead of asking `GatewayConfig::load` for one.
        Some(Command::Setup {
            check,
            force,
            print_env,
            upstream,
            allow_agent_host,
            no_prompt,
            vault,
            vault_path,
            import,
        }) => cmd_setup(
            SetupOptions {
                check,
                force,
                print_env,
                upstream,
                allow_agent_host,
                no_prompt,
                vault,
                vault_path,
                import,
            },
            cli.config.as_deref(),
            colorize,
        ),
        // Same reasoning: `update` answers a question about the binary, not
        // about a gateway, and must work when the config is broken.
        Some(Command::Update {
            offline,
            json,
            timeout,
        }) => cmd_update(offline, json, timeout, colorize).await,
        None => {
            eprintln!("error: nothing to mask");
            eprintln!();
            eprintln!("  mask FILE…             mask it to FILE_masked, next to the original");
            eprintln!("  mask 'text'             masked text on stdout");
            eprintln!("  mask < file             stdin");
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
                force: flags.force || cli.force,
                stdout: flags.stdout || cli.stdout,
                text: flags.text || cli.text,
                strict: flags.strict || cli.strict,
                copy_unknown: flags.copy_unknown || cli.copy_unknown,
                allow_agent_host: flags.allow_agent_host || cli.allow_agent_host,
                vault_path: flags.vault_path.or(cli.vault_path.clone()),
            };
            let config = GatewayConfig::load(cli.config.as_deref())?;
            cmd_quick_mask(&input, &flags, &config, colorize)
        }
        Some(command) => {
            let config = GatewayConfig::load(cli.config.as_deref())?;
            match command {
                Command::Check {
                    text,
                    explain,
                    json,
                } => cmd_check(&text, explain, json, &config, colorize),
                Command::Audit {
                    files,
                    strict,
                    no_output,
                } => cmd_audit(&files, strict, no_output, &config, colorize),
                Command::Dict { action } => match action {
                    DictAction::Add { term, kind, file } => {
                        cmd_dict_add(&term, &kind, file.as_deref(), &config, colorize)
                    }
                    DictAction::List { file } => cmd_dict_list(file.as_deref(), &config, colorize),
                    DictAction::Check { file } => {
                        cmd_dict_check(file.as_deref(), &config, colorize)
                    }
                },
                Command::Chat {
                    text,
                    model,
                    url,
                    timeout,
                } => cmd_chat(&text, &config, &model, url.as_deref(), timeout, colorize).await,
                Command::Status { url, timeout, json } => {
                    cmd_status(&config, url.as_deref(), timeout, json, colorize).await
                }
                Command::Session {
                    url,
                    timeout,
                    json,
                    full,
                    values,
                    admin_token,
                } => {
                    cmd_session(
                        &config,
                        url.as_deref(),
                        timeout,
                        json,
                        full,
                        values,
                        admin_token.as_deref(),
                        colorize,
                    )
                    .await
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
                        allow_agent_host,
                    },
                    &config,
                    colorize,
                ),
                Command::Serve { .. }
                | Command::Setup { .. }
                | Command::Update { .. }
                | Command::Quick(_) => unreachable!("handled above"),
            }
        }
    }
}

/// The gateway is an operator-run process: it holds the upstream key and the
/// live mapping table, so an AI agent's shell may not start it by accident.
///
/// Agents are welcome as *clients* of a gateway a human started. This check
/// covers the other direction — an agent quietly standing up an instance with
/// the human's credentials — and is deliberately loud and overridable rather
/// than silent.
fn refuse_agent_host(config: &GatewayConfig, allow_agent_host: bool) -> Result<()> {
    refuse_agent_host_for("start the gateway", config, allow_agent_host)
}

/// The same guard for `mask setup`: it writes the file that holds the upstream
/// key, so it belongs to a human's terminal for the same reason `mask serve`
/// does. One flag (`--allow-agent-host`) and one variable
/// (`MASK_ALLOW_AGENT_HOST`) opt out, exactly as for `serve`.
fn refuse_agent_host_for(
    action: &str,
    config: &GatewayConfig,
    allow_agent_host: bool,
) -> Result<()> {
    if !config.agent_host_guard || allow_agent_host {
        return Ok(());
    }
    if std::env::var("MASK_ALLOW_AGENT_HOST").is_ok_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    }) {
        return Ok(());
    }
    match crate::gateway::guard::agent_origin() {
        Some(origin) => bail!(
            "{}",
            crate::gateway::guard::agent_host_refusal_for(action, &origin)
        ),
        None => Ok(()),
    }
}

fn init_tracing(level: &str) {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_new(level.to_uppercase())
        .or_else(|_| EnvFilter::try_new("info"))
        .expect("static filter is valid");
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

#[derive(Subcommand, Debug)]
enum DictAction {
    /// add a term (or correct its type); a running gateway merges it live
    Add {
        /// the term to register
        term: String,
        /// entity type: person, org, location, address, phone, email, account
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

fn session_for(config: &GatewayConfig) -> Result<Session> {
    let dictionary = match &config.dictionary_path {
        Some(path) => UserDictionary::load(path)
            .with_context(|| format!("cannot load dictionary {}", path.display()))?,
        None => UserDictionary::new(),
    };
    Ok(Session::with_capacity(
        dictionary,
        config.use_ner,
        config.session_capacity,
    ))
}

fn gateway_url(config: &GatewayConfig, override_url: Option<&str>) -> String {
    match override_url {
        Some(url) => url.trim_end_matches('/').to_string(),
        None => format!("http://{}:{}", config.host, config.port),
    }
}

fn http_client(timeout_secs: f64) -> Result<reqwest::Client> {
    crate::install_crypto_provider();
    reqwest::Client::builder()
        .timeout(Duration::from_secs_f64(timeout_secs.max(0.1)))
        .build()
        .context("cannot build HTTP client")
}

async fn fetch_snapshot(base_url: &str, token: &str, timeout_secs: f64) -> Result<Value> {
    let client = http_client(timeout_secs)?;
    let mut request = client.get(format!("{base_url}/status"));
    if !token.is_empty() {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.context("gateway unreachable")?;
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!("gateway returned {status}: {}", body.trim());
    }
    serde_json::from_str(&body).context("gateway returned invalid JSON")
}

// --- rendering ---------------------------------------------------------------

fn get_u64(snapshot: &Value, section: &str, key: &str) -> u64 {
    snapshot
        .get(section)
        .and_then(|s| s.get(key))
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

fn get_str<'a>(snapshot: &'a Value, section: &str, key: &str) -> Option<&'a str> {
    snapshot
        .get(section)
        .and_then(|s| s.get(key))
        .and_then(Value::as_str)
}

fn get_bool(snapshot: &Value, section: &str, key: &str) -> bool {
    snapshot
        .get(section)
        .and_then(|s| s.get(key))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn get_list(snapshot: &Value, section: &str, key: &str) -> Vec<String> {
    snapshot
        .get(section)
        .and_then(|s| s.get(key))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Indicator panel for `mask status` and the website widget (pure).
pub fn render_status(snapshot: &Value, colorize: bool) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(paint(
        "mask gateway — reliability indicators",
        BOLD,
        colorize,
    ));
    let uptime = snapshot
        .get("uptime_seconds")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    lines.push(paint(&format!("uptime {uptime:.0}s"), DIM, colorize));
    lines.push(String::new());

    let leak_gate = get_str(snapshot, "posture", "leak_gate").unwrap_or("?");
    let leak_gate_active = get_bool(snapshot, "posture", "leak_gate_active");
    lines.push(format!(
        "{} leak gate        {}{}",
        light(leak_gate_active, colorize),
        leak_gate,
        if leak_gate_active {
            paint("  (fail-closed)", GREEN, colorize)
        } else {
            paint("  (warn only — PII may pass)", RED, colorize)
        }
    ));

    let scope = get_str(snapshot, "posture", "session_scope").unwrap_or("?");
    let records = get_u64(snapshot, "posture", "mapping_records");
    lines.push(format!(
        "{} session         {}  (mapping table: {} records)",
        light(true, colorize),
        scope,
        records
    ));

    let ner = get_bool(snapshot, "posture", "ner");
    lines.push(format!(
        "{} ner             {}",
        light(ner, colorize),
        if ner {
            "built-in name detection on"
        } else {
            "off — rules/dictionary only"
        }
    ));

    let terms = get_u64(snapshot, "posture", "dictionary_terms");
    let reloads = get_u64(snapshot, "counts", "dictionary_reloads");
    let live = if reloads > 0 {
        paint(
            &format!(
                "  ({reloads} live reload{})",
                if reloads == 1 { "" } else { "s" }
            ),
            DIM,
            colorize,
        )
    } else {
        String::new()
    };
    lines.push(format!(
        "{} dictionary      {} terms{}",
        light(true, colorize),
        terms,
        live
    ));

    let token_set = get_bool(snapshot, "posture", "gateway_token");
    lines.push(format!(
        "{} gateway token  {}",
        light(token_set, colorize),
        if token_set {
            "required (both entrances)"
        } else {
            "not set (localhost only)"
        }
    ));

    // Unmasked paths: the one posture that can put a request on a route the
    // masking layer never saw. Amber as soon as the allowlist carries a path
    // mask does not ship with; the shipped default is named, not hidden.
    let widened = get_bool(snapshot, "posture", "passthrough_widened");
    let allowlist = get_list(snapshot, "posture", "passthrough_allowlist");
    let listed = if allowlist.is_empty() {
        "none".to_string()
    } else {
        allowlist.join(", ")
    };
    lines.push(format!(
        "{} unmasked paths  {}{}",
        light(!widened, colorize),
        listed,
        if widened {
            paint(
                "  (forwarded without masking — widened past the default)",
                YELLOW,
                colorize,
            )
        } else {
            paint("  (default)", DIM, colorize)
        }
    ));

    // The admin channel: whether an operator token exists in this process. A
    // green lamp means "the table leaves only if you ask from this terminal".
    let admin = get_str(snapshot, "posture", "admin_channel").unwrap_or("off");
    lines.push(format!(
        "{} admin channel  {}",
        light(admin == "human", colorize),
        match admin {
            "human" => "human (export/import/reload need the terminal token)",
            "closed" => "closed — no operator terminal (admin refused; dictionary reload is local)",
            _ => "off (admin_require_human = false)",
        }
    ));
    lines.push(String::new());

    for (label, key) in [
        ("requests", "requests_total"),
        ("entities masked", "entities_masked"),
        ("tokens restored", "tokens_restored"),
        ("leak blocks", "leak_blocks"),
        ("paths denied", "paths_denied"),
        ("auth denied", "auth_denied"),
        ("admin refusals", "admin_gate_refusals"),
        ("unmasked forwards", "passthrough_forwards"),
    ] {
        lines.push(format!(
            "  {label:<16}{}",
            paint(&get_u64(snapshot, "counts", key).to_string(), DIM, colorize)
        ));
    }
    let unresolved = get_u64(snapshot, "counts", "tokens_unresolved");
    lines.push(format!(
        "  {:<16}{}",
        "unresolved",
        paint(
            &unresolved.to_string(),
            if unresolved == 0 { GREEN } else { RED },
            colorize
        )
    ));
    let repaired = get_u64(snapshot, "counts", "tokens_fuzzy_repaired");
    if repaired > 0 {
        lines.push(format!(
            "  {:<16}{}",
            "repaired tokens",
            paint(&repaired.to_string(), YELLOW, colorize)
        ));
    }
    lines.join("\n")
}

/// Longest cell `mask session` prints before `--full` (terminal cells).
const SESSION_CELL_WIDTH: usize = 24;

/// Terminal cells, approximated: CJK and most emoji take two.
/// ponytail: not the full Unicode width table; the wide text here is Japanese
/// labels and values, which this covers.
fn char_width(c: char) -> usize {
    if c as u32 >= 0x1100 {
        2
    } else {
        1
    }
}

fn cell_width(text: &str) -> usize {
    text.chars().map(char_width).sum()
}

fn truncate_cell(text: &str, full: bool) -> String {
    if full || cell_width(text) <= SESSION_CELL_WIDTH {
        return text.to_string();
    }
    let mut out = String::new();
    let mut width = 0;
    for ch in text.chars() {
        let w = char_width(ch);
        if width + w > SESSION_CELL_WIDTH {
            out.push('…');
            break;
        }
        out.push(ch);
        width += w;
    }
    out
}

fn pad_cell(text: &str, width: usize) -> String {
    format!(
        "{text}{}",
        " ".repeat(width.saturating_sub(cell_width(text)))
    )
}

/// Table for `mask session` (pure; the gateway's `/admin/session` snapshot).
///
/// `value_sha256_prefix` is the default because a terminal may be shared or
/// scrolled back; `--values` is the same opt-in shape as `check --explain`.
pub fn render_session(snapshot: &Value, full: bool, values: bool, colorize: bool) -> String {
    let scope = snapshot
        .get("session_scope")
        .and_then(Value::as_str)
        .unwrap_or("?");
    if scope == "request" {
        return format!(
            "mask session — request  {}\n  nothing persists between requests; set session.scope = \"global\" to inspect a session",
            paint("(empty by design)", DIM, colorize)
        );
    }
    let records = snapshot.get("records").and_then(Value::as_u64).unwrap_or(0);
    let total = snapshot
        .get("total_occurrences")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let capacity = snapshot
        .get("capacity")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let remaining = snapshot
        .get("remaining")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut lines = vec![format!(
        "{} {}  ({} {}, {} {} · id pool {}/{} left)",
        paint("mask session —", BOLD, colorize),
        scope,
        records,
        if records == 1 { "entity" } else { "entities" },
        total,
        if total == 1 {
            "occurrence"
        } else {
            "occurrences"
        },
        remaining,
        capacity
    )];
    let entries = snapshot
        .get("entries")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if entries.is_empty() {
        lines.push("  (nothing masked this session yet)".to_string());
        return lines.join("\n");
    }
    let rows: Vec<(String, String, String, String)> = entries
        .iter()
        .map(|entry| {
            let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("?");
            let token = entry.get("token").and_then(Value::as_str).unwrap_or("?");
            let occurrences = entry
                .get("occurrences")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .to_string();
            let value: String = if values {
                entry
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or("—")
                    .to_string()
            } else {
                match entry.get("value_sha256_prefix").and_then(Value::as_str) {
                    Some(hash) => format!("sha256:{hash}"),
                    None => "—".to_string(),
                }
            };
            (
                truncate_cell(kind, full),
                truncate_cell(token, full),
                occurrences,
                truncate_cell(&value, full),
            )
        })
        .collect();
    let kind_w = rows
        .iter()
        .map(|r| cell_width(&r.0))
        .chain([cell_width("kind")])
        .max()
        .unwrap_or(4);
    let token_w = rows
        .iter()
        .map(|r| cell_width(&r.1))
        .chain([cell_width("token")])
        .max()
        .unwrap_or(5);
    let occ_w = rows
        .iter()
        .map(|r| r.2.len())
        .chain([cell_width("occurrences")])
        .max()
        .unwrap_or(11);
    lines.push(format!(
        "  {}  {}  {}  {}",
        pad_cell("kind", kind_w),
        pad_cell("token", token_w),
        pad_cell("occurrences", occ_w),
        "value"
    ));
    for (kind, token, occurrences, value) in rows {
        let value = if values {
            value
        } else {
            paint(&value, DIM, colorize)
        };
        lines.push(format!(
            "  {}  {}  {}  {}",
            pad_cell(&kind, kind_w),
            pad_cell(&token, token_w),
            pad_cell(&occurrences, occ_w),
            value
        ));
    }
    lines.join("\n")
}

/// Counts per entity type, ordered by label; shared by `check` and `audit`.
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
pub fn render_check(_masked: &str, result: &DetectionResult, colorize: bool) -> String {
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
            "  {} ready          phrases like this leave the machine only as {} via the gateway (if the gateway isn't running, run `mask serve` next)",
            light(true, colorize),
            paint("⟦token⟧", DIM, colorize)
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
    }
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
                paint("  (unmasked name before an honorific)", YELLOW, colorize)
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
            "  next            {} and re-run: the line stays unmasked until then",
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
                paint("  (unmasked name before an honorific)", YELLOW, colorize)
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
            "  next            {} and run it again: the line stays unmasked until then",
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

fn cmd_check(
    args: &[String],
    explain: bool,
    json: bool,
    config: &GatewayConfig,
    colorize: bool,
) -> Result<i32> {
    let Some(text) = read_prompt(args) else {
        eprintln!("error: no text given (pass it as an argument or pipe via stdin)");
        return Ok(1);
    };
    let mut session = session_for(config)?;
    let (masked, result, suspicions) = session.masked_conservatively(&text)?;
    // Detection already ran in `masked`; explain re-runs the same layers for
    // labels only, so enabling it cannot change what is masked.
    let explanations = explain.then(|| session.explain(&text));
    println!("{masked}");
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
        return Ok(0);
    }
    eprintln!("{}", paint("[mask check]", DIM, colorize));
    eprintln!("{}", render_check(&masked, &result, colorize));
    if let Some(explanations) = explanations {
        eprintln!("{}", paint("[explain]", DIM, colorize));
        eprintln!("{}", render_explain(&explanations));
        // Opt-in and local only: the gateway's logs and block responses always
        // carry hashes, never raw values. Printed to stderr so stdout stays the
        // pipeable masked text.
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
                paint(&entity.text, YELLOW, colorize),
                type_ja(entity.kind),
                entity.start,
                entity.end
            );
        }
    }
    Ok(0)
}

fn cmd_audit(
    files: &[PathBuf],
    strict: bool,
    no_output: bool,
    config: &GatewayConfig,
    colorize: bool,
) -> Result<i32> {
    let inputs = read_audit_inputs(files)?;
    let mut session = session_for(config)?;
    let multiple = inputs.len() > 1;
    let mut suspicious = 0usize;
    for (label, text) in &inputs {
        let (masked, result) = session.masked(text)?;
        let hints = scan_suspicions(text, &result);
        suspicious += hints.len();
        if !no_output {
            if multiple {
                println!("==> {label} <==");
            }
            println!("{masked}");
            if multiple {
                println!();
            }
        }
        eprintln!("{}", render_audit(label, text, &result, &hints, colorize));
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
fn dictionary_path(config: &GatewayConfig, file: Option<&Path>) -> PathBuf {
    file.map(Path::to_path_buf)
        .or_else(|| config.dictionary_path.clone())
        .unwrap_or_else(|| PathBuf::from("dictionary.tsv"))
}

fn cmd_dict_add(
    term: &str,
    kind: &str,
    file: Option<&Path>,
    config: &GatewayConfig,
    colorize: bool,
) -> Result<i32> {
    let Some(kind) = EntityType::from_name(kind) else {
        let names: Vec<&str> = EntityType::ALL.iter().map(|kind| kind.as_str()).collect();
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
            "note: mask.toml has no [mask].dictionary — add `dictionary = \"{}\"` so the gateway loads this file",
            path.display()
        ),
        Some(configured) if !same_file(configured, &path) => eprintln!(
            "note: the gateway watches {}; this edit is not live. Pass --file to match",
            configured.display()
        ),
        Some(_) => eprintln!(
            "{}",
            paint(
                "[mask] a running gateway merges additions on the next request; removals take effect on restart",
                DIM,
                colorize
            )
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

fn cmd_dict_list(file: Option<&Path>, config: &GatewayConfig, colorize: bool) -> Result<i32> {
    let path = dictionary_path(config, file);
    let dictionary = UserDictionary::load(&path)
        .with_context(|| format!("cannot load dictionary {}", path.display()))?;
    if dictionary.is_empty() {
        eprintln!("(no terms in {})", path.display());
        return Ok(0);
    }
    let mut entries: Vec<(&str, EntityType)> = dictionary.entries().collect();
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

fn cmd_dict_check(file: Option<&Path>, config: &GatewayConfig, colorize: bool) -> Result<i32> {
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
                "[mask] skipped lines would be ignored by the gateway; fix them or they never mask",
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
    config: &GatewayConfig,
    colorize: bool,
) -> Result<i32> {
    // `mask DIR DST` is the cp-shaped export. A directory can never be
    // quick-masked, so the shape is unambiguous; one directory argument keeps
    // the old refusal (the message names the missing destination).
    if args.len() == 2 && !flags.text && !flags.stdout {
        let src = Path::new(&args[0]);
        if src.is_dir() {
            return cmd_export(src, Path::new(&args[1]), flags, config, colorize);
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
    let mut session = session_for(config)?;
    let mut suspicious = 0usize;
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
                let (masked, result) = session.masked(&text)?;
                let hints = scan_suspicions(&text, &result);
                suspicious += hints.len();
                let label = path.display().to_string();
                let target = masked_path(path);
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
                    eprintln!(
                        "{}",
                        render_quick_mask(&label, Some(&target), &text, &result, &hints, colorize)
                    );
                }
            }
        }
    }
    eprintln!("{}", one_way_note(colorize));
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
/// table is left on disk to leak).
fn one_way_note(colorize: bool) -> String {
    paint(
        "  one-way: this table lives in this process only — the masked text cannot be restored. \
         `mask chat` or a harness pointed at `mask serve` is the route that keeps the way back.",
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
    print_env: bool,
    upstream: Option<String>,
    allow_agent_host: bool,
    no_prompt: bool,
    vault: bool,
    vault_path: Option<PathBuf>,
    import: Option<PathBuf>,
}

/// Default upstream for a new config, same as `GatewayConfig::default()`.
const DEFAULT_UPSTREAM_BASE: &str = "https://api.openai.com/v1";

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
    // The file this writes holds the upstream key, so it is a human's action
    // for the same reason `mask serve` is. Checked before any file is read.
    refuse_agent_host_for(
        "write the config",
        &GatewayConfig::from_env(),
        opts.allow_agent_host,
    )?;

    let target = setup_target(config)?;
    if target.exists() && !opts.force {
        // `--print-env` asks a question about the config that is already there,
        // so it answers without writing anything: the client token lives in
        // that file, and this is the operator taking their own copy of it.
        if opts.print_env {
            let existing = GatewayConfig::load(Some(&target))?;
            for line in harness_exports(&endpoint(&existing), &existing.gateway_token) {
                println!("{line}");
            }
            eprintln!(
                "{}",
                paint(
                    &format!("[mask setup] {} left untouched", target.display()),
                    DIM,
                    colorize
                )
            );
            return Ok(0);
        }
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
            "hint: `mask setup --check` validates it without printing a value; `--print-env` prints the client exports; `--force` regenerates it"
        );
        return Ok(1);
    }

    // A regeneration must not lose the secret the operator already has.
    let kept_key = std::fs::read_to_string(&target)
        .ok()
        .and_then(|text| GatewayConfig::from_toml(&text).ok())
        .map(|old| (old.upstream_api_key, old.gateway_token))
        .unwrap_or_default();
    let (kept_key, kept_token) = kept_key;

    let answers = ask_upstream(
        opts.upstream.as_deref().unwrap_or(DEFAULT_UPSTREAM_BASE),
        &kept_key,
        opts.no_prompt,
        colorize,
    )?;
    // A URL that cannot work is a usage error (2), whether it came from a
    // prompt or from `--upstream`, and nothing is written for it.
    if let Err(message) = check_upstream_url(&answers.base_url) {
        eprintln!("error: {message}");
        return Ok(2);
    }
    let token = if kept_token.is_empty() {
        mint_client_token()?
    } else {
        kept_token
    };
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    std::fs::create_dir_all(&parent)
        .with_context(|| format!("cannot create {}", parent.display()))?;
    let dictionary = absolute_path(&parent.join("dictionary.tsv"));

    let config_text = setup_config_text(&answers.base_url, &answers.api_key, &token, &dictionary);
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
            "  upstream        {}",
            paint(&answers.base_url, DIM, colorize)
        ),
        format!(
            "{} upstream key    {}",
            light(!answers.api_key.is_empty(), colorize),
            match answers.key_source {
                KeySource::Prompted => "set (read from the terminal; never printed)".to_string(),
                KeySource::Kept => "kept from the previous config (never printed)".to_string(),
                KeySource::Empty => paint(
                    &format!(
                        "empty — paste it into {} (or set MASK_UPSTREAM_API_KEY)",
                        target.display()
                    ),
                    YELLOW,
                    colorize
                ),
            }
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
        format!(
            "  client token    {}  (hand this to clients as their API key)",
            paint(&token, BOLD, colorize)
        ),
        format!("  proxy env       {}", proxy_env_summary(colorize)),
    ];
    // The "it works" line: the same detector the gateway runs, on a fixed
    // sample, with no network and no upstream key involved. Parsed from the
    // text that was just written, so what gets verified is the real file.
    match GatewayConfig::from_toml(&config_text)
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
    let base = endpoint(&GatewayConfig::from_env());
    // `--print-env` is for `mask setup --print-env >> ~/.profile`: stdout then
    // carries the export lines and nothing else, so a pipe stays usable.
    if opts.print_env {
        eprintln!("{}", lines.join("\n"));
        for line in harness_exports(&base, &token) {
            println!("{line}");
        }
    } else {
        println!("{}", lines.join("\n"));
    }
    eprintln!("{}", paint("[mask setup] next", DIM, colorize));
    if answers.api_key.is_empty() {
        eprintln!("  1. paste the upstream key:  $EDITOR {}", target.display());
    } else {
        eprintln!("  1. upstream key: set — nothing to paste");
    }
    eprintln!(
        "  2. verify without printing a value:  mask setup --check{}",
        if config.is_some() {
            " --config <same path>"
        } else {
            ""
        }
    );
    eprintln!("  3. start the gateway from this terminal:  mask serve");
    eprintln!(
        "  4. point a harness at it (`mask setup --print-env` prints these as export lines):"
    );
    for line in harness_exports(&base, &token) {
        eprintln!("     {line}");
    }
    Ok(0)
}

/// Where the upstream key in the new config came from.
#[derive(Debug, PartialEq, Eq)]
pub enum KeySource {
    /// Typed into a hidden prompt on the operator's terminal.
    Prompted,
    /// Carried over from the config being regenerated.
    Kept,
    /// Nothing to write: the file says how to add one.
    Empty,
}

struct UpstreamAnswers {
    base_url: String,
    api_key: String,
    key_source: KeySource,
}

/// The fixed sample the canary masks. Synthetic on purpose: proving that
/// masking works must not require — or reveal — anything of the operator's.
const CANARY_SAMPLE: &str = "山田太郎さんに 090-1234-5678 で連絡する";

/// Mask the sample through the same detector the gateway uses.
///
/// This is what makes "it works" observable at setup time: detection is local,
/// so it needs no key, no network and no running gateway. It fails closed — a
/// sample that comes back with a real value still in it is a failure, not a
/// warning.
fn masking_canary(config: &GatewayConfig) -> Result<(String, usize)> {
    let mut session = session_for(config)?;
    let (masked, result) = session.masked(CANARY_SAMPLE)?;
    if masked.contains("山田太郎") || masked.contains("090-1234-5678") {
        bail!("the sample came back unmasked; rules or dictionary are not being applied");
    }
    if result.entities.is_empty() {
        bail!("the sample produced no entities; check `[mask].use_ner` and the dictionary");
    }
    Ok((masked, result.entities.len()))
}

/// Ask for the two upstream values on the operator's terminal.
///
/// The key is read with echo off, from `/dev/tty` rather than stdin, so it
/// never travels through a pipe, a shell history, `ps`, or a log. When there is
/// no terminal to ask on (a pipe, CI, Windows), the scaffold is written with an
/// empty key and the file says how to add one — never read with echo on.
fn ask_upstream(
    default_base: &str,
    kept_key: &str,
    no_prompt: bool,
    colorize: bool,
) -> Result<UpstreamAnswers> {
    if no_prompt || !terminal_ready() {
        return Ok(UpstreamAnswers {
            base_url: default_base.to_string(),
            api_key: kept_key.to_string(),
            key_source: if kept_key.is_empty() {
                KeySource::Empty
            } else {
                KeySource::Kept
            },
        });
    }
    let prompt = format!("upstream base_url [{default_base}]: ");
    let base_url = match prompt_line(&prompt)? {
        Some(line) if !line.trim().is_empty() => line.trim().to_string(),
        _ => default_base.to_string(),
    };
    let hint = if kept_key.is_empty() {
        "upstream api_key (hidden, Enter to add it later): "
    } else {
        "upstream api_key (hidden, Enter keeps the current key): "
    };
    let typed = prompt_secret(hint)?.unwrap_or_default();
    let (api_key, key_source) = classify_key(&typed, kept_key);
    eprintln!(
        "{}",
        paint(
            &format!(
                "[mask setup] upstream key {}",
                match key_source {
                    KeySource::Prompted => "read from the terminal (never echoed, never logged)",
                    KeySource::Kept => "kept from the existing config",
                    KeySource::Empty => "left empty — add it to the file when you are ready",
                }
            ),
            DIM,
            colorize
        )
    );
    Ok(UpstreamAnswers {
        base_url,
        api_key,
        key_source,
    })
}

/// Which key a new config gets, and where it came from.
///
/// The whole decision, with no terminal in it: a typed key wins, a blank answer
/// keeps what the file already had, and nothing at all stays empty. Everything
/// else in [`ask_upstream`] is the terminal plumbing around this answer.
pub fn classify_key(typed: &str, kept: &str) -> (String, KeySource) {
    let typed = typed.trim();
    if !typed.is_empty() {
        return (typed.to_string(), KeySource::Prompted);
    }
    if kept.is_empty() {
        (String::new(), KeySource::Empty)
    } else {
        (kept.to_string(), KeySource::Kept)
    }
}

/// Whether there is a terminal to ask on. Asking is never attempted otherwise:
/// a prompt read from a pipe would put the key in a shell pipeline.
#[cfg(unix)]
fn terminal_ready() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok()
}

#[cfg(not(unix))]
fn terminal_ready() -> bool {
    // No portable way to turn echo off, and reading a key with echo on is worse
    // than asking the operator to paste it into the file.
    false
}

/// Read one line from the terminal (echo as usual).
#[cfg(unix)]
fn prompt_line(prompt: &str) -> Result<Option<String>> {
    use std::io::{BufRead, Write};

    let Ok(mut tty) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    else {
        return Ok(None);
    };
    write!(tty, "{prompt}")?;
    tty.flush()?;
    let mut reader = std::io::BufReader::new(tty);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line))
}

/// Read one line from the terminal with echo off.
///
/// If echo cannot be turned off, this fails instead of reading: an echoed key
/// is on the terminal's scrollback, in a screen share, in a recording. The
/// guard restores echo even when the read fails.
#[cfg(unix)]
fn prompt_secret(prompt: &str) -> Result<Option<String>> {
    use std::io::{BufRead, Write};

    let Ok(tty) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    else {
        return Ok(None);
    };
    let mut out = tty
        .try_clone()
        .context("cannot use the terminal for input")?;
    write!(out, "{prompt}")?;
    out.flush()?;
    let echo_off = EchoOff::disable()?;
    let mut reader = std::io::BufReader::new(tty);
    let mut line = String::new();
    let read = reader.read_line(&mut line);
    drop(echo_off);
    let _ = writeln!(out);
    let _ = out.flush();
    read.context("cannot read the terminal")?;
    Ok(Some(line))
}

#[cfg(not(unix))]
fn prompt_line(_prompt: &str) -> Result<Option<String>> {
    Ok(None)
}

#[cfg(not(unix))]
fn prompt_secret(_prompt: &str) -> Result<Option<String>> {
    Ok(None)
}

/// Turns terminal echo off for as long as it lives.
struct EchoOff;

impl EchoOff {
    #[cfg(unix)]
    fn disable() -> Result<Self> {
        stty(&["-echo"])?;
        Ok(EchoOff)
    }

    #[cfg(not(unix))]
    fn disable() -> Result<Self> {
        bail!("cannot hide terminal input on this platform")
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        #[cfg(unix)]
        let _ = stty(&["echo"]);
    }
}

#[cfg(unix)]
fn stty(args: &[&str]) -> Result<()> {
    let tty = std::fs::File::open("/dev/tty").context("no terminal to configure")?;
    let status = std::process::Command::new("stty")
        .args(args)
        .stdin(tty)
        .status()
        .context("cannot run stty to control terminal echo")?;
    if !status.success() {
        bail!("cannot control terminal echo (stty {args:?} failed)");
    }
    Ok(())
}

/// Harness export lines for copy-paste. Nothing is edited on the client side:
/// those settings belong to the user.
///
/// With no `gateway.token`, an empty API key would be worse than useless (a
/// harness may reject it, or the reader may paste it over a real one), so the
/// key lines become a comment that says why no credential is needed.
fn harness_exports(base: &str, token: &str) -> Vec<String> {
    let key = |name: &str| {
        if token.is_empty() {
            format!(
                "# {name}: gateway.token is not set (loopback only), so no credential is needed"
            )
        } else {
            format!("export {name}={token}")
        }
    };
    vec![
        format!("export ANTHROPIC_BASE_URL={base}"),
        key("ANTHROPIC_API_KEY"),
        format!("export OPENAI_BASE_URL={base}/v1"),
        key("OPENAI_API_KEY"),
    ]
}

/// Where clients reach a gateway running with this config.
fn endpoint(config: &GatewayConfig) -> String {
    format!("http://{}:{}", config.host, config.port)
}

const SETUP_DICTIONARY_STUB: &str = "\
# mask dictionary: <term>\\t<type>, one term per line.
#
# `mask dict add <term> --type person` appends here, and a running gateway
# merges the addition on the next request. Anything the detector misses
# (`mask audit` points at the likely ones) belongs here.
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
    let user = crate::gateway::config::user_config_path();
    if let Some(path) = user.as_deref().filter(|path| path.exists()) {
        return Ok(path.to_path_buf());
    }
    let local = PathBuf::from(crate::gateway::config::DEFAULT_CONFIG_NAME);
    if local.exists() {
        return Ok(local);
    }
    Ok(user.unwrap_or(local))
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// 32 bytes from the OS CSPRNG, base64: a client token long enough that the
/// only way in is the copy the operator hands out.
fn mint_client_token() -> Result<String> {
    use base64::Engine as _;

    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).context("OS CSPRNG unavailable")?;
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// Shape of an upstream base URL, without ever reproducing the URL.
#[derive(Debug, PartialEq, Eq)]
pub enum UrlShape {
    /// http(s), a host, and whether credentials sit in the userinfo part.
    Ok {
        tls: bool,
        userinfo: bool,
    },
    /// Something else — `ftp://`, a bare host, a relative path.
    NotHttp,
    Empty,
}

pub fn upstream_url_shape(url: &str) -> UrlShape {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return UrlShape::Empty;
    }
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return UrlShape::NotHttp;
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return UrlShape::NotHttp;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return UrlShape::NotHttp;
    }
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if host.is_empty() {
        return UrlShape::NotHttp;
    }
    UrlShape::Ok {
        tls: scheme == "https",
        userinfo: authority.contains('@'),
    }
}

pub fn check_upstream_url(url: &str) -> Result<(), String> {
    match upstream_url_shape(url) {
        UrlShape::Ok { .. } => Ok(()),
        UrlShape::Empty => Err("the upstream base URL is empty; pass --upstream <url>".to_string()),
        UrlShape::NotHttp => Err(
            "the upstream base URL must start with http:// or https:// — pass --upstream <url>"
                .to_string(),
        ),
    }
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
/// nothing this understands — a stale copy that predates the flag, or a file
/// that is not mask at all.
fn version_of(binary: &Path) -> Option<String> {
    let output = std::process::Command::new(binary)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    version_from_output(&String::from_utf8_lossy(&output.stdout))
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

/// Numeric components, so `1.10.0` compares above `1.9.3`.
fn version_key(version: &str) -> Vec<u64> {
    version
        .trim_start_matches('v')
        .split(['.', '-', '+'])
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect()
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
            entry.version.as_deref().unwrap_or("?"),
            marker
        ));
    }
    lines.push(String::new());
    match (offline, lookup_error, latest) {
        (true, _, _) => lines.push(paint("crates.io   not queried (--offline)", DIM, colorize)),
        (false, Some(error), _) => lines.push(format!(
            "{} crates.io   {}",
            light(false, colorize),
            paint(&format!("could not be queried: {error}"), YELLOW, colorize)
        )),
        (false, None, Some(latest)) => {
            let behind = is_behind(installed, latest);
            lines.push(format!(
                "{} crates.io   latest {}  {}",
                light(!behind, colorize),
                paint(latest, BOLD, colorize),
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
        // `target/debug/mask` while an identical 1.0.1 sits on PATH is the
        // expected state, not a stale copy.
        if first.version.as_deref() != Some(installed) {
            lines.push(String::new());
            lines.push(format!(
                "{} a stale copy wins: bare `mask` runs {}{}",
                light(false, colorize),
                paint(&first.path.display().to_string(), YELLOW, colorize),
                match first.version.as_deref() {
                    Some(version) => format!(" ({version})"),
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
    let up_to_date = match (&latest, offline) {
        (Some(latest), _) => Some(!is_behind(&installed, latest)),
        (None, true) => None,
        (None, false) => None,
    };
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

/// Latest published version of the package.
///
/// `MASK_UPDATE_URL` points this at a mirror or at a test server: the response
/// carries a version number and nothing else, so a wrong URL can only produce a
/// wrong number, never a leak.
async fn fetch_latest_version(timeout: f64) -> Result<String> {
    let url = std::env::var("MASK_UPDATE_URL").unwrap_or_else(|_| CRATES_IO_API.to_string());
    crate::install_crypto_provider();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs_f64(timeout.max(0.1)))
        .user_agent(CRATES_IO_USER_AGENT)
        .build()
        .context("cannot build HTTP client")?;
    let response = client
        .get(&url)
        .header("Accept", "application/json")
        .send()
        .await
        .context("crates.io unreachable")?;
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("crates.io returned {}", status.as_u16());
    }
    let value: Value = serde_json::from_str(&body).context("crates.io returned invalid JSON")?;
    value
        .pointer("/crate/max_version")
        .or_else(|| value.pointer("/crate/newest_version"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("crates.io answered without crate.max_version"))
}

/// One line of the `mask setup --check` report.
pub struct CheckLine {
    pub label: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// The doctor's report (pure). Counts, names and booleans only: `/status` makes
/// the same promise, and this panel is meant to be pasteable into an issue.
pub fn render_setup_check(path: &Path, lines: &[CheckLine], colorize: bool) -> String {
    let mut out = vec![format!(
        "mask setup --check — {}",
        paint(&path.display().to_string(), DIM, colorize)
    )];
    for line in lines {
        out.push(format!(
            "{} {:<14}{}",
            light(line.ok, colorize),
            line.label,
            line.detail
        ));
    }
    let problems = lines.iter().filter(|line| !line.ok).count();
    out.push(String::new());
    out.push(if problems == 0 {
        format!(
            "{} nothing to fix — `mask serve` will start from this file",
            light(true, colorize)
        )
    } else {
        format!(
            "{} {problems} thing{} to fix before `mask serve` behaves",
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
fn prompt_passphrase(label: &str) -> Result<String> {
    use std::io::{BufRead, Write};
    #[cfg(not(unix))]
    {
        // No `/dev/tty` to open: the terminal check is stdin's, and echo stays
        // on. Both stated in the README; every other property (no flag,
        // environment variable or file form) holds.
        use std::io::IsTerminal;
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
        return Ok(line.trim_end_matches(['\r', '\n']).to_string());
    }
    #[cfg(unix)]
    {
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
        let guard = EchoGuard::disable(out.try_clone()?);
        let mut line = String::new();
        let read = reader.read_line(&mut line);
        drop(guard);
        writeln!(out)?;
        out.flush()?;
        read.context("cannot read the passphrase")?;
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }
}

/// Turn terminal echo off while a passphrase is typed, and back on however
/// this scope ends (including a read error).
struct EchoGuard {
    tty: std::fs::File,
    disabled: bool,
}

impl EchoGuard {
    #[cfg(unix)]
    fn disable(tty: std::fs::File) -> Self {
        let disabled = std::process::Command::new("stty")
            .arg("-echo")
            .stdin(std::process::Stdio::from(tty.try_clone().unwrap_or_else(
                |_| {
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open("/dev/tty")
                        .expect("/dev/tty is open")
                },
            )))
            .status()
            .is_ok_and(|status| status.success());
        EchoGuard { tty, disabled }
    }

    #[cfg(not(unix))]
    fn disable(tty: std::fs::File) -> Self {
        // Windows has no `stty`; the passphrase is read with echo on and the
        // manual says so. Every other property (TTY only, no flag) holds.
        EchoGuard {
            tty,
            disabled: false,
        }
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        if !self.disabled {
            return;
        }
        if let Ok(clone) = self.tty.try_clone() {
            let _ = std::process::Command::new("stty")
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
    // action for the same reason `mask serve` is.
    refuse_agent_host_for(
        "create the vault",
        &GatewayConfig::from_env(),
        allow_agent_host,
    )?;
    let vault = vault_at(dir);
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
    config: &GatewayConfig,
    colorize: bool,
) -> Result<i32> {
    refuse_agent_host_for(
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
    let mut table = match vault.open(None) {
        Ok(table) => table,
        Err(error) => {
            eprintln!("error: {error}");
            return Ok(1);
        }
    };
    let mut session = session_for(config)?;
    // Allocate this export's ids against the vault, not against a fresh
    // shuffle: every binding the vault already holds is imported first, so an id
    // it owns is never handed to a different value and the copy we are about to
    // write stays restorable. A vault that fills the id space fails the export
    // instead of reusing a bound id.
    if let Err(clash) = crate::export::bind_against_vault(&mut session, &table) {
        eprintln!("error: {clash}");
        eprintln!(
            "hint: the vault's own table is inconsistent; nothing was exported. `mask export` \
             refuses rather than write a copy that could restore to the wrong person"
        );
        return Ok(1);
    }
    let options = crate::export::ExportOptions {
        copy_unknown: flags.copy_unknown,
        force: flags.force,
        ocr_models: config.ocr_models.as_deref(),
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
        eprintln!(
            "  {} copied verbatim --copy-unknown — its contents were never examined",
            copied
        );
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

fn cmd_restore(opts: RestoreOptions, config: &GatewayConfig, colorize: bool) -> Result<i32> {
    // Restoring is the human's side of the vault: it produces the values
    // themselves, so it belongs to a human's terminal exactly as `serve` does.
    refuse_agent_host_for("restore the mapping table", config, opts.allow_agent_host)?;
    let vault = vault_at(opts.vault_path.as_deref());
    if !vault.exists() {
        eprintln!("error: no vault at {}", vault.dir().display());
        eprintln!("hint: create one with `mask setup --vault`");
        return Ok(1);
    }
    unlock_vault(&vault)?;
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
        None => println!("{}", restored.text),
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
        eprintln!("warning: {warning}");
    }
    Ok(0)
}

fn cmd_setup_check(config: Option<&Path>, colorize: bool) -> Result<i32> {
    let resolved = match GatewayConfig::resolve_path(config) {
        Ok(resolved) => resolved,
        Err(error) => {
            eprintln!("error: {error:#}");
            return Ok(1);
        }
    };
    let Some(path) = resolved else {
        eprintln!(
            "error: no config found (checked --config, $MASK_CONFIG, the config directory and ./mask.toml)"
        );
        eprintln!("hint: run `mask setup` from your own terminal to write one");
        return Ok(1);
    };
    let loaded = match GatewayConfig::load(config) {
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
    let mut lines: Vec<CheckLine> = Vec::new();
    lines.push(CheckLine {
        label: "file",
        ok: true,
        detail: file_mode_detail(&path),
    });
    lines.push(match upstream_url_shape(&loaded.upstream_base_url) {
        UrlShape::Ok { tls, userinfo } => CheckLine {
            label: "upstream url",
            ok: !userinfo,
            detail: format!(
                "{}{}",
                if tls {
                    "https"
                } else {
                    "http — plaintext (fine on loopback, a downgrade off it)"
                },
                if userinfo {
                    " with credentials in the URL; move them to MASK_UPSTREAM_API_KEY"
                } else {
                    ", no userinfo"
                }
            ),
        },
        UrlShape::Empty => CheckLine {
            label: "upstream url",
            ok: false,
            detail: "empty — `mask serve` would send requests nowhere".to_string(),
        },
        UrlShape::NotHttp => CheckLine {
            label: "upstream url",
            ok: false,
            detail: "not http:// or https://".to_string(),
        },
    });
    lines.push(CheckLine {
        label: "upstream key",
        ok: !loaded.upstream_api_key.is_empty(),
        detail: if loaded.upstream_api_key.is_empty() {
            "not set — paste it into the file or set MASK_UPSTREAM_API_KEY".to_string()
        } else {
            "set (never printed)".to_string()
        },
    });
    lines.push(CheckLine {
        label: "gateway token",
        ok: true,
        detail: if loaded.gateway_token.is_empty() {
            "not set — loopback only, no client authentication".to_string()
        } else {
            format!("set ({} chars)", loaded.gateway_token.len())
        },
    });
    lines.push(dictionary_check_line(&loaded));
    lines.push(masking_check_line(&loaded));
    lines.push(images_check_line(&loaded));
    lines.push(CheckLine {
        label: "agent guard",
        ok: loaded.agent_host_guard,
        detail: if loaded.agent_host_guard {
            "on — `mask serve`/`mask setup` refuse an agent's shell".to_string()
        } else {
            "off — an agent's shell may start the gateway".to_string()
        },
    });
    lines.push(CheckLine {
        label: "admin channel",
        ok: loaded.admin_require_human && !loaded.admin_allow_remote,
        detail: match (loaded.admin_require_human, loaded.admin_allow_remote) {
            (true, false) => "human only — export/import need the terminal token".to_string(),
            (true, true) => {
                "human only, but reachable off loopback (admin_allow_remote)".to_string()
            }
            (false, _) => {
                "off — export/import need no operator token (admin_require_human = false)"
                    .to_string()
            }
        },
    });
    lines.push(CheckLine {
        label: "leak gate",
        ok: loaded.leak_gate.is_active(),
        detail: if loaded.leak_gate.is_active() {
            "block — a request that still holds a real value is refused".to_string()
        } else {
            "warn — a detected value is logged and then sent".to_string()
        },
    });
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

fn dictionary_check_line(config: &GatewayConfig) -> CheckLine {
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
fn masking_check_line(config: &GatewayConfig) -> CheckLine {
    match masking_canary(config) {
        Ok((masked, entities)) => CheckLine {
            label: "masking",
            ok: true,
            detail: format!(
                "works — sample → 「{masked}」  ({entities} entities, no network, no key)"
            ),
        },
        Err(error) => CheckLine {
            label: "masking",
            ok: false,
            detail: format!("not verified: {error:#}"),
        },
    }
}

fn images_check_line(config: &GatewayConfig) -> CheckLine {
    use crate::images::ImageMode;

    match config.image_mode {
        ImageMode::Drop => CheckLine {
            label: "images",
            ok: true,
            detail: "drop — pixels never leave (the default)".to_string(),
        },
        ImageMode::Pass => CheckLine {
            label: "images",
            ok: true,
            detail: "pass — pixels are forwarded unexamined (explicit opt-out)".to_string(),
        },
        ImageMode::Ocr => {
            #[cfg(feature = "ocr")]
            {
                match crate::images::pp_ocr::resolve_model_dir(config.ocr_models.as_deref()) {
                    Some(dir) if dir.is_dir() => CheckLine {
                        label: "images",
                        ok: true,
                        detail: format!("ocr — model directory {}", dir.display()),
                    },
                    _ => CheckLine {
                        label: "images",
                        ok: false,
                        detail: "ocr — no model directory found; the gateway would drop images"
                            .to_string(),
                    },
                }
            }
            #[cfg(not(feature = "ocr"))]
            {
                CheckLine {
                    label: "images",
                    ok: false,
                    detail: "ocr — this binary has no `ocr` feature; it refuses to start"
                        .to_string(),
                }
            }
        }
    }
}

/// Which proxy variables are set — names only. A proxy URL can carry
/// credentials, and reqwest reads these straight from the gateway's
/// environment: there is no `[upstream] proxy` key in mask.toml to leak from.
fn proxy_env_summary(colorize: bool) -> String {
    let set: Vec<&str> = PROXY_VARIABLES
        .iter()
        .copied()
        .filter(|name| std::env::var(name).is_ok_and(|value| !value.trim().is_empty()))
        .collect();
    if set.is_empty() {
        paint("none set (upstream calls go direct)", DIM, colorize)
    } else {
        let unset: Vec<&str> = PROXY_VARIABLES
            .iter()
            .copied()
            .filter(|name| !set.contains(name))
            .collect();
        format!(
            "{} set{} — reqwest honours them for upstream calls",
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
/// fail-closed choice, and the file says which is which.
fn setup_config_text(base_url: &str, api_key: &str, token: &str, dictionary: &Path) -> String {
    format!(
        "\
# mask gateway configuration — written by `mask setup`
#
# This file holds your upstream API key: keep it mode 600 and outside any
# checkout a coding agent works in (that is why setup put it here).
# `mask setup --check` re-reads it without printing a value.
#
# Environment variables override this file; mask.toml.example lists them all.

[server]
host = \"127.0.0.1\"
port = 8080

[upstream]
base_url = {base_url}
api_key = {api_key}                 # paste the upstream key here, or use MASK_UPSTREAM_API_KEY

[mask]
use_ner = true                   # built-in name detection, no model download
dictionary = {dictionary}

[session]
scope = \"global\"                 # pseudonyms stay stable across the turns of a conversation
capacity = 256                   # entities one session can bind before it refuses more

[gateway]
token = {token}
passthrough_allowlist = [\"/v1/models\"]   # every other path is refused (403)
leak_gate = \"block\"              # a request that still holds a real value is refused
admin_require_human = true        # export/import need the token printed at startup
admin_allow_remote = false        # admin endpoints answer loopback clients only
agent_host_guard = true           # `mask serve` refuses an AI agent's shell
status_public = false             # /status stays behind gateway.token
# images = \"drop\"                # \"drop\" (default) | \"ocr\" (needs --features ocr + models) | \"pass\"
",
        base_url = toml_string(base_url),
        api_key = toml_string(api_key),
        token = toml_string(token),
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

async fn cmd_chat(
    args: &[String],
    config: &GatewayConfig,
    model: &str,
    url: Option<&str>,
    timeout: f64,
    colorize: bool,
) -> Result<i32> {
    let Some(prompt) = read_prompt(args) else {
        eprintln!("error: no prompt given");
        return Ok(1);
    };
    let base = gateway_url(config, url);
    let client = http_client(timeout)?;
    let mut request = client
        .post(format!("{base}/v1/chat/completions"))
        .json(&json!({
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
        }));
    if !config.gateway_token.is_empty() {
        request = request.bearer_auth(&config.gateway_token);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            eprintln!(
                "error: gateway at {base} unreachable ({}); is `mask serve` running?",
                error
                    .without_url()
                    .to_string()
                    .split(':')
                    .next()
                    .unwrap_or("request failed")
            );
            return Ok(1);
        }
    };
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        let message = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|value| {
                value
                    .get("error")
                    .and_then(|error| error.get("message"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .unwrap_or_else(|| body.chars().take(200).collect());
        eprintln!("error: gateway returned {}: {message}", status.as_u16());
        return Ok(1);
    }
    let data: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let mut content = String::new();
    if let Some(choices) = data.get("choices").and_then(Value::as_array) {
        for choice in choices {
            if let Some(text) = choice
                .get("message")
                .and_then(|message| message.get("content"))
                .and_then(Value::as_str)
            {
                content = text.to_string();
                break;
            }
        }
    }
    println!("{content}");

    // Instant-reliability footer: the gateway's own per-request indicators.
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("?")
            .to_string()
    };
    let masked_n = header("X-Mask-Masked");
    let restored_n = header("X-Mask-Restored");
    let unresolved_n = header("X-Mask-Unresolved");
    let clean = unresolved_n == "0" || unresolved_n == "?";
    let line = format!(
        "masked {masked_n} / restored {restored_n} / unresolved {unresolved_n} / leak gate {}",
        header("X-Mask-Leak-Gate")
    );
    eprintln!(
        "{}{}",
        paint("[mask] ", DIM, colorize),
        paint(&line, if clean { GREEN } else { RED }, colorize)
    );
    Ok(0)
}

async fn cmd_status(
    config: &GatewayConfig,
    url: Option<&str>,
    timeout: f64,
    json: bool,
    colorize: bool,
) -> Result<i32> {
    let base = gateway_url(config, url);
    let snapshot = match fetch_snapshot(&base, &config.gateway_token, timeout).await {
        Ok(snapshot) => snapshot,
        Err(error) => {
            eprintln!("error: gateway at {base} unreachable ({error})");
            return Ok(1);
        }
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
        return Ok(0);
    }
    println!("{}", render_status(&snapshot, colorize));
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_session(
    config: &GatewayConfig,
    url: Option<&str>,
    timeout: f64,
    json: bool,
    full: bool,
    values: bool,
    admin_token: Option<&str>,
    colorize: bool,
) -> Result<i32> {
    let base = gateway_url(config, url);
    let client = http_client(timeout)?;
    let mut request = client.get(format!("{base}/admin/session"));
    if values {
        request = request.query(&[("values", "true")]);
    }
    if !config.gateway_token.is_empty() {
        request = request.bearer_auth(&config.gateway_token);
    }
    if let Some(token) = admin_token {
        request = request.header("x-mask-admin", token);
    }
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            eprintln!("error: gateway at {base} unreachable ({error})");
            return Ok(1);
        }
    };
    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let code = parsed
            .pointer("/error/code")
            .and_then(Value::as_str)
            .unwrap_or("");
        let message = parsed
            .pointer("/error/message")
            .and_then(Value::as_str)
            .unwrap_or_else(|| body.trim());
        eprintln!("error: gateway returned {}: {message}", status.as_u16());
        if matches!(
            code,
            "mask_admin_no_human" | "mask_admin_closed" | "mask_admin_disabled"
        ) {
            eprintln!(
                "hint: pass the operator token printed on the gateway's terminal as --admin-token"
            );
        }
        return Ok(1);
    }
    let snapshot: Value = serde_json::from_str(&body).context("gateway returned invalid JSON")?;
    if json {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
        return Ok(0);
    }
    println!("{}", render_session(&snapshot, full, values, colorize));
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
