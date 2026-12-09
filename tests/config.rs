//! Configuration tests: TOML shape, defaults, validation, and the keys 2.0
//! refuses instead of silently ignoring.
//!
//! The defaults are the posture: the detector on, one process-wide table, a
//! capacity that fails closed, and no judge at all (so an ambiguous candidate is
//! masked rather than passed).

use std::io::Write;

use mask::config::{Config, SessionScope, DEFAULT_CONFIG_NAME};
use mask::judge::JudgeConfig;

const FULL_TOML: &str = r#"
[mask]
use_ner = false
dictionary = "dict.tsv"
ocr_models = "/models"

[session]
scope = "global"
capacity = 64

[judge]
endpoint = "http://127.0.0.1:11434/v1"
model = "qwen2.5:7b"
timeout_seconds = 3.5
context_chars = 32
"#;

fn write_temp(name: &str, content: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("mask-config-{}-{name}", std::process::id()));
    let mut file = std::fs::File::create(&path).expect("create");
    file.write_all(content.as_bytes()).expect("write");
    path
}

#[test]
fn defaults_are_the_closed_posture() {
    let config = Config::default();
    assert!(config.use_ner);
    assert!(config.dictionary_path.is_none());
    assert_eq!(config.session_scope, SessionScope::Global);
    assert_eq!(config.session_capacity, 256);
    assert!(config.ocr_models.is_none());
    // No judge: every ambiguous candidate is masked and reported.
    assert!(!config.judge.is_configured());
    assert!(!config.judge.allow_remote);
    assert_eq!(config.judge.timeout_seconds, 10.0);
    assert_eq!(config.judge.context_chars, 64);
    assert_eq!(DEFAULT_CONFIG_NAME, "mask.toml");
}

#[test]
fn full_toml_loads_every_section() {
    let config = Config::from_toml(FULL_TOML).expect("parse");
    config.validate().expect("valid");
    assert!(!config.use_ner);
    assert_eq!(
        config.dictionary_path.as_ref().unwrap().to_str().unwrap(),
        "dict.tsv"
    );
    assert_eq!(
        config.ocr_models.as_ref().unwrap().to_str().unwrap(),
        "/models"
    );
    assert_eq!(config.session_scope, SessionScope::Global);
    assert_eq!(config.session_capacity, 64);
    assert!(config.judge.is_configured());
    assert_eq!(
        config.judge.endpoint.as_deref(),
        Some("http://127.0.0.1:11434/v1")
    );
    assert_eq!(config.judge.model.as_deref(), Some("qwen2.5:7b"));
    assert_eq!(config.judge.timeout_seconds, 3.5);
    assert_eq!(config.judge.context_chars, 32);
}

#[test]
fn empty_toml_keeps_defaults() {
    let config = Config::from_toml("").expect("parse");
    assert_eq!(config.session_scope, SessionScope::Global);
    assert_eq!(config.session_capacity, 256);
    assert!(!config.judge.is_configured());
}

/// The 1.x sections are gone. Ignoring them would leave an operator believing
/// their `leak_gate` or `upstream` settings still mean something, so each one is
/// refused by name.
#[test]
fn sections_that_went_with_the_gateway_are_refused_by_name() {
    for (toml, needle) in [
        ("[server]\nport = 8080\n", "[server]"),
        (
            "[upstream]\nbase_url = \"https://api.example.test/v1\"\n",
            "[upstream]",
        ),
        ("[gateway]\nleak_gate = \"block\"\n", "[gateway]"),
    ] {
        let error = Config::from_toml(toml).expect_err("refuses a removed section");
        let text = error.to_string();
        assert!(text.contains(needle), "{text}");
        assert!(text.contains("removed in 2.0"), "{text}");
    }
}

#[test]
fn invalid_values_are_rejected() {
    for toml in [
        "[session]\nscope = \"nope\"\n",
        // A CLI process has no request boundary to reset a table at.
        "[session]\nscope = \"request\"\n",
        "[session]\ncapacity = 0\n",
        "this is not toml",
        // Two judges at once is ambiguous, not a preference.
        "[judge]\nendpoint = \"http://127.0.0.1:1/v1\"\ncommand = [\"judge\"]\n",
        // A model name alone has nothing to talk to.
        "[judge]\nmodel = \"qwen\"\n",
        // Candidates carry the real values: off-machine needs a recorded choice.
        "[judge]\nendpoint = \"https://judge.example.test/v1\"\n",
        "[judge]\nendpoint = \"http://127.0.0.1:1/v1\"\ntimeout_seconds = 0\n",
        "[judge]\ncommand = []\n",
        // Typos in the section are refused rather than read as "not configured".
        "[judge]\nendpont = \"http://127.0.0.1:1/v1\"\n",
    ] {
        let parsed = Config::from_toml(toml).and_then(|config| config.validate());
        assert!(parsed.is_err(), "accepted: {toml:?}");
    }
}

#[test]
fn a_remote_judge_is_accepted_when_it_is_recorded() {
    let config = Config::from_toml(
        "[judge]\nendpoint = \"https://judge.example.test/v1\"\nallow_remote = true\n",
    )
    .expect("parse");
    config.validate().expect("a recorded exception is valid");
    assert!(config.judge.allow_remote);
}

#[test]
fn unknown_keys_are_ignored() {
    let config = Config::from_toml("[mask]\nfuture_flag = 1\n").expect("parse");
    assert!(config.use_ner);
}

#[test]
fn load_reads_an_explicit_path() {
    let path = write_temp("explicit.toml", "[session]\ncapacity = 12\n");
    let config = Config::load(Some(&path)).expect("load");
    assert_eq!(config.session_capacity, 12);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn load_validates_the_judge_endpoint() {
    let path = write_temp(
        "remote-judge.toml",
        "[judge]\nendpoint = \"https://judge.example.test/v1\"\n",
    );
    let error = Config::load(Some(&path)).expect_err("refuses a remote judge");
    assert!(error.to_string().contains("allow_remote"), "{error}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn load_rejects_a_missing_path() {
    let error = Config::load(Some(std::path::Path::new("/nonexistent/mask.toml")));
    assert!(error.is_err());
    assert!(error
        .unwrap_err()
        .to_string()
        .contains("config file not found"));
}

#[test]
fn scope_names_are_stable() {
    assert_eq!(SessionScope::Global.as_str(), "global");
}

#[test]
fn the_judge_section_defaults_are_the_conservative_ones() {
    let judge = JudgeConfig::default();
    assert_eq!(judge.timeout_seconds, 10.0);
    assert_eq!(judge.context_chars, 64);
    assert!(!judge.allow_remote);
    assert!(judge.endpoint.is_none() && judge.command.is_none());
    assert!(judge.build().is_none());
}
