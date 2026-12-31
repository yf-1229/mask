//! Configuration: mask.toml with environment overrides.
//!
//! Precedence (lowest to highest):
//!     defaults < mask.toml < MASK_* environment variables < CLI flags
//!
//! Which file is read (first match wins):
//!
//! - `--config <path>`
//! - `$MASK_CONFIG`
//! - `$XDG_CONFIG_HOME/mask/mask.toml` (`~/.config/mask/mask.toml` by default)
//!
//! A config sitting in the working directory is **not** read: a checkout is
//! somewhere an AI agent writes, and a planted config chooses the dictionary
//! (whose `keep` lines would leave real values visible in every later run) and
//! the judge command (which receives real candidate values on stdin) — the
//! run-4 finding dictionary-keep-unmask-via-config-provenance. Its presence is
//! a loud refusal with the migration path, never a silent load and never a
//! silent ignore. The operator names the file explicitly (`--config`) or runs
//! `mask setup`; both are the operator's own trust decision, which is the
//! provenance this resolution exists to bind. The `MASK_*` overrides are
//! treated as the operator's own environment (set by their shell or
//! deployment); influencing another process's environment is a different
//! principal position than writing files in a checkout.
//!
//! The operator's config directory outranks the working directory on purpose:
//! a checkout is somewhere an AI agent writes, and the dictionary should not be
//! reachable from there by accident. See [`user_config_path`].
//!
//! There is no upstream key and no server section any more: mask 2.0 does not
//! relay traffic. A 1.x file still parses far enough to be told what happened —
//! `[server]`, `[upstream]` and `[gateway]` are refused by name rather than
//! ignored, because a silently dropped `leak_gate` or `upstream` key would read
//! as a posture that is no longer there.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;

use crate::judge::JudgeConfig;

pub const DEFAULT_CONFIG_NAME: &str = "mask.toml";

/// How long one mapping table lives. A CLI process is one command, so the
/// table's lifetime *is* the process; `request` (a fresh table per request)
/// only existed while mask was a server and is refused rather than ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionScope {
    Global,
}

impl SessionScope {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionScope::Global => "global",
        }
    }
}

#[derive(Clone)]
pub struct Config {
    pub use_ner: bool,
    pub dictionary_path: Option<PathBuf>,
    /// Distinct entities one run can bind before new ones are refused. A
    /// too-small value fails closed, it never makes the tool panic.
    pub session_capacity: u32,
    pub session_scope: SessionScope,
    /// Model directory for the `ocr` feature (`[mask] ocr_models`). Absent:
    /// searched next to the binary, then the user config directory.
    pub ocr_models: Option<PathBuf>,
    /// The local correctness judge (`[judge]`). Unset: no judge, and the
    /// conservative layer (mask what the detectors could not vouch for) is the
    /// whole answer.
    pub judge: JudgeConfig,
    /// The optional local structurer for `mask structure` (`[structure]`).
    /// Unset: the deterministic tokenizer is the whole answer, which is a
    /// supported way to run.
    pub structure: StructureConfig,
}

/// Nothing in here is a secret: the upstream key and the client token left with
/// the gateway. Printed as-is, which keeps `--config` debugging honest.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("use_ner", &self.use_ner)
            .field("dictionary_path", &self.dictionary_path)
            .field("session_capacity", &self.session_capacity)
            .field("session_scope", &self.session_scope)
            .field("ocr_models", &self.ocr_models)
            .field("judge", &self.judge)
            .field("structure", &self.structure)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            use_ner: true,
            dictionary_path: None,
            session_capacity: crate::replace::DEFAULT_SESSION_CAPACITY,
            session_scope: SessionScope::Global,
            ocr_models: None,
            judge: JudgeConfig::default(),
            structure: StructureConfig::default(),
        }
    }
}

// --- TOML shape -------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    /// Removed in 2.0. Present in a 1.x file, so it is refused by name.
    server: Option<toml::Value>,
    /// Removed in 2.0 (there is no upstream any more).
    upstream: Option<toml::Value>,
    /// Removed in 2.0 (no gateway, no admin channel, no leak gate).
    gateway: Option<toml::Value>,
    mask: Option<MaskSection>,
    session: Option<SessionSection>,
    judge: Option<JudgeConfig>,
    structure: Option<StructureSection>,
}

#[derive(Debug, Deserialize)]
struct MaskSection {
    use_ner: Option<bool>,
    dictionary: Option<String>,
    ocr_models: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SessionSection {
    scope: Option<String>,
    capacity: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct StructureSection {
    command: Option<Vec<String>>,
    timeout_seconds: Option<f64>,
    types: Option<Vec<String>>,
    coarsen: Option<Vec<String>>,
    verify_pass: Option<bool>,
}

/// The optional local structurer behind `mask structure`.
///
/// The contract mirrors `judge.command`: the text goes in on **stdin**, a noun
/// proposal JSON comes back on **stdout**, stderr is ignored, and nothing is
/// spawned through a shell. A configured structurer that fails, times out or
/// answers nonsense refuses the run's output — the union layer is never
/// allowed to silently disappear.
#[derive(Clone, Debug)]
pub struct StructureConfig {
    pub command: Option<Vec<String>>,
    pub timeout_seconds: f64,
    /// Labels this project adds to the structure type table.
    pub types: Vec<String>,
    /// Built-in labels collapsed to `その他名詞` (less disclosure, never more).
    pub coarsen: Vec<String>,
    /// Ask the structurer a second time for what the first answer missed and
    /// union the two. Off by default: it doubles the call count, and with it
    /// the chance a configured layer fails to answer and refuses the run.
    pub verify_pass: bool,
}

impl Default for StructureConfig {
    fn default() -> Self {
        StructureConfig {
            command: None,
            timeout_seconds: 10.0,
            types: Vec::new(),
            coarsen: Vec::new(),
            verify_pass: false,
        }
    }
}

impl StructureConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(argv) = &self.command {
            if argv.is_empty() || argv.iter().any(|part| part.trim().is_empty()) {
                bail!("structure.command must name a program; an empty command is refused");
            }
        }
        if self.timeout_seconds.is_nan() || self.timeout_seconds <= 0.0 {
            bail!("structure.timeout_seconds must be > 0");
        }
        Ok(())
    }
}

impl Config {
    /// Load config from `path`, `MASK_CONFIG`, or the user config directory.
    /// A config in the working directory is refused, not loaded (see the module
    /// doc).
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let resolved = Self::resolve_path(path)?;
        match resolved {
            Some(path) => {
                let text = std::fs::read_to_string(&path)
                    .with_context(|| format!("cannot read config {}", path.display()))?;
                let mut config = Self::from_toml(&text)?;
                config.apply_env()?;
                config.validate()?;
                Ok(config)
            }
            None => {
                let mut config = Config::default();
                config.apply_env()?;
                config.validate()?;
                Ok(config)
            }
        }
    }

    /// Defaults plus the `MASK_*` environment overrides, with no file read.
    ///
    /// `mask setup` needs this: it has to answer before a config exists, and the
    /// environment is half of the effective configuration (the precedence is
    /// defaults < the file < `MASK_*` < CLI flags). An override that is present
    /// but not a valid value is an error, not a silent ignore.
    pub fn from_env() -> Result<Self> {
        let mut config = Config::default();
        config.apply_env()?;
        Ok(config)
    }

    /// Parse a TOML document (no environment overrides). Useful for tests.
    pub fn from_toml(text: &str) -> Result<Self> {
        let file: FileConfig =
            toml::from_str(text).map_err(|e| anyhow!("invalid mask.toml: {e}"))?;
        if file.server.is_some() {
            bail!(
                "[server] was removed in 2.0: mask no longer starts a server. Delete the \
                 section (there is nothing to bind to) and run the CLI instead"
            );
        }
        if file.upstream.is_some() {
            bail!(
                "[upstream] was removed in 2.0: mask no longer relays traffic to an LLM API, so \
                 there is no upstream key to hold. Delete the section; if you still need the \
                 1.x proxy, stay on mask 1.x"
            );
        }
        if file.gateway.is_some() {
            bail!(
                "[gateway] was removed in 2.0: there is no token, allowlist, leak gate or admin \
                 channel any more. The outbound leak gate is replaced by the output gate, which \
                 has no off switch. Delete the section"
            );
        }

        let mut config = Config::default();
        if let Some(mask) = file.mask {
            if let Some(use_ner) = mask.use_ner {
                config.use_ner = use_ner;
            }
            if let Some(dictionary) = mask.dictionary {
                config.dictionary_path = Some(PathBuf::from(dictionary));
            }
            if let Some(dir) = mask.ocr_models {
                config.ocr_models = Some(PathBuf::from(dir));
            }
        }
        if let Some(session) = file.session {
            if let Some(scope) = session.scope {
                config.session_scope = match scope.as_str() {
                    "global" => SessionScope::Global,
                    "request" => bail!(
                        "session.scope = \"request\" was removed in 2.0: a CLI process is one \
                         command, so there is no per-request table to reset. Use \"global\""
                    ),
                    other => bail!("session.scope must be \"global\", got {other:?}"),
                };
            }
            if let Some(capacity) = session.capacity {
                if capacity < 1 {
                    bail!("session.capacity must be >= 1");
                }
                config.session_capacity = capacity;
            }
        }
        if let Some(structure) = file.structure {
            if let Some(command) = structure.command {
                config.structure.command = Some(command);
            }
            if let Some(timeout) = structure.timeout_seconds {
                config.structure.timeout_seconds = timeout;
            }
            if let Some(types) = structure.types {
                config.structure.types = types;
            }
            if let Some(coarsen) = structure.coarsen {
                config.structure.coarsen = coarsen;
            }
            if let Some(verify) = structure.verify_pass {
                config.structure.verify_pass = verify;
            }
        }
        if let Some(judge) = file.judge {
            config.judge = judge;
        }
        Ok(config)
    }

    /// The whole config, checked once: a judge endpoint that would ship
    /// candidates off the machine is refused here, before any text is read.
    pub fn validate(&self) -> Result<()> {
        self.judge.validate()?;
        self.structure.validate()
    }

    /// Apply the `MASK_*` overrides. A variable that is set but does not hold
    /// a valid value is an error: silently keeping the default would turn an
    /// operator's typo (a boundary value included) into a different posture
    /// than the one they asked for.
    fn apply_env(&mut self) -> Result<()> {
        if let Ok(value) = std::env::var("MASK_USE_NER") {
            self.use_ner = env_bool(&value);
        }
        if let Ok(value) = std::env::var("MASK_DICTIONARY") {
            if !value.trim().is_empty() {
                self.dictionary_path = Some(PathBuf::from(value.trim()));
            }
        }
        if let Ok(value) = std::env::var("MASK_SESSION_CAPACITY") {
            let capacity = value
                .trim()
                .parse::<u32>()
                .with_context(|| format!("MASK_SESSION_CAPACITY={value:?} is not a number"))?;
            if capacity < 1 {
                bail!("MASK_SESSION_CAPACITY must be >= 1 (got {capacity})");
            }
            self.session_capacity = capacity;
        }
        if let Ok(value) = std::env::var("MASK_OCR_MODELS") {
            if !value.trim().is_empty() {
                self.ocr_models = Some(PathBuf::from(value.trim()));
            }
        }
        if let Ok(value) = std::env::var("MASK_STRUCTURE_COMMAND") {
            let parts: Vec<String> = value
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>();
            if !parts.is_empty() {
                self.structure.command = Some(parts);
            }
        }
        if let Ok(value) = std::env::var("MASK_STRUCTURE_TIMEOUT_SECONDS") {
            let seconds = value.trim().parse::<f64>().with_context(|| {
                format!("MASK_STRUCTURE_TIMEOUT_SECONDS={value:?} is not a number")
            })?;
            if seconds <= 0.0 || seconds.is_nan() {
                bail!("MASK_STRUCTURE_TIMEOUT_SECONDS must be > 0 (got {value:?})");
            }
            self.structure.timeout_seconds = seconds;
        }
        if let Ok(value) = std::env::var("MASK_JUDGE_ENDPOINT") {
            self.judge.endpoint = Some(value);
        }
        if let Ok(value) = std::env::var("MASK_JUDGE_MODEL") {
            self.judge.model = Some(value);
        }
        if let Ok(value) = std::env::var("MASK_JUDGE_COMMAND") {
            let parts: Vec<String> = value
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>();
            if !parts.is_empty() {
                self.judge.command = Some(parts);
            }
        }
        if let Ok(value) = std::env::var("MASK_JUDGE_TIMEOUT_SECONDS") {
            let seconds = value
                .trim()
                .parse::<f64>()
                .with_context(|| format!("MASK_JUDGE_TIMEOUT_SECONDS={value:?} is not a number"))?;
            if seconds <= 0.0 || seconds.is_nan() {
                bail!("MASK_JUDGE_TIMEOUT_SECONDS must be > 0 (got {value:?})");
            }
            self.judge.timeout_seconds = seconds;
        }
        if let Ok(value) = std::env::var("MASK_JUDGE_CONTEXT_CHARS") {
            let chars = value
                .trim()
                .parse::<usize>()
                .with_context(|| format!("MASK_JUDGE_CONTEXT_CHARS={value:?} is not a number"))?;
            self.judge.context_chars = chars;
        }
        if let Ok(value) = std::env::var("MASK_JUDGE_ALLOW_REMOTE") {
            self.judge.allow_remote = env_bool(&value);
        }
        Ok(())
    }

    /// The path a load would read, or `None` when no config exists yet.
    ///
    /// Public because `mask setup` answers the same question: it writes to the
    /// file in use rather than creating a second one that would shadow it.
    ///
    /// A config file in the working directory is a refusal, not a fallback (see
    /// the module doc): the message names the migration path, because a silent
    /// ignore would read as "my project config applied" when it did not.
    pub fn resolve_path(path: Option<&Path>) -> Result<Option<PathBuf>> {
        if let Some(path) = path {
            if !path.exists() {
                bail!("config file not found: {}", path.display());
            }
            return Ok(Some(path.to_path_buf()));
        }
        if let Ok(env) = std::env::var("MASK_CONFIG") {
            let path = PathBuf::from(env);
            if !path.exists() {
                bail!("config file not found: {}", path.display());
            }
            return Ok(Some(path));
        }
        // The operator's own file wins over whatever sits in the working
        // directory: a checkout is a place an agent writes to, the config
        // directory is not (see AGENTS.md and SECURITY.md).
        if let Some(path) = user_config_path().filter(|path| path.exists()) {
            return Ok(Some(path));
        }
        let local = PathBuf::from(DEFAULT_CONFIG_NAME);
        if local.exists() {
            bail!(
                "refusing to load {} from the working directory: a checkout is where an agent \
                 writes, and a planted config chooses the dictionary (its `keep` lines would \
                 leave real values visible in every later run) and the judge command (which \
                 receives real candidate values on stdin). Pass --config {} explicitly if you \
                 trust this file, or run `mask setup` to write the operator config outside the \
                 checkout",
                local.display(),
                local.display()
            );
        }
        Ok(None)
    }
}

fn env_bool(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes"
    )
}

/// The operator's config file: `$XDG_CONFIG_HOME/mask/mask.toml`, falling back
/// to `~/.config/mask/mask.toml` (`%APPDATA%\mask\mask.toml` on Windows).
///
/// Keeping the real file here, instead of in a checkout, means an agent working
/// in the repository is not one `read_file` away from the dictionary and the
/// vault path: the file is outside the project, where agent harnesses deny
/// access by default (see AGENTS.md).
pub fn user_config_path() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("XDG_CONFIG_HOME") {
        let dir = dir.trim();
        if !dir.is_empty() {
            return Some(PathBuf::from(dir).join("mask").join(DEFAULT_CONFIG_NAME));
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()?;
    let home = home.trim();
    if home.is_empty() {
        return None;
    }
    let base = if cfg!(windows) {
        std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(home))
    } else {
        PathBuf::from(home).join(".config")
    };
    Some(base.join("mask").join(DEFAULT_CONFIG_NAME))
}

/// The operator's config *directory* (the parent of [`user_config_path`]).
/// Used to locate optional data files — the OCR models — that belong to the
/// operator, not to a checkout.
pub fn user_config_dir() -> PathBuf {
    user_config_path()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}
