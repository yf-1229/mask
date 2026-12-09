//! Environment-override tests, isolated in their own test binary.
//!
//! `Config::load` layers `MASK_*` variables on top of the file, so an operator
//! can point a container at another dictionary without mounting a config.
//! Environment variables are process-global, hence the separate file: nothing
//! else in the suite can observe these mutations.

use std::sync::{Mutex, MutexGuard};

use mask::config::{Config, DEFAULT_CONFIG_NAME};

/// Environment variables are process-global: serialise the whole file.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn env_lock() -> MutexGuard<'static, ()> {
    ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner())
}

fn temp_path(name: &str) -> std::path::PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!("mask-env-{}-{name}", std::process::id()));
    path
}

/// An empty config, so a `load(None)` in this test binary never reads the
/// machine's own file (a 1.x one is refused by name, which is not what these
/// tests are about). Returns the path it set.
fn isolate(name: &str) -> std::path::PathBuf {
    let path = temp_path(name);
    std::fs::write(&path, "").expect("write");
    std::env::set_var("MASK_CONFIG", &path);
    path
}

#[test]
fn environment_overrides_the_file() {
    let _guard = env_lock();
    let path = temp_path("override.toml");
    std::fs::write(
        &path,
        "[mask]\nuse_ner = false\n[session]\ncapacity = 1111\n",
    )
    .expect("write");

    std::env::set_var("MASK_USE_NER", "1");
    std::env::set_var("MASK_SESSION_CAPACITY", "2222");
    std::env::set_var("MASK_DICTIONARY", "/tmp/env-dict.tsv");
    std::env::set_var("MASK_JUDGE_ENDPOINT", "http://127.0.0.1:11434/v1");
    std::env::set_var("MASK_JUDGE_MODEL", "qwen2.5:7b");
    std::env::set_var("MASK_JUDGE_TIMEOUT_SECONDS", "4.5");
    std::env::set_var("MASK_JUDGE_CONTEXT_CHARS", "16");

    let config = Config::load(Some(&path)).expect("load");
    assert!(config.use_ner);
    assert_eq!(config.session_capacity, 2222);
    assert_eq!(
        config.dictionary_path.as_deref(),
        Some(std::path::Path::new("/tmp/env-dict.tsv"))
    );
    assert_eq!(
        config.judge.endpoint.as_deref(),
        Some("http://127.0.0.1:11434/v1")
    );
    assert_eq!(config.judge.model.as_deref(), Some("qwen2.5:7b"));
    assert_eq!(config.judge.timeout_seconds, 4.5);
    assert_eq!(config.judge.context_chars, 16);

    for key in [
        "MASK_USE_NER",
        "MASK_SESSION_CAPACITY",
        "MASK_DICTIONARY",
        "MASK_JUDGE_ENDPOINT",
        "MASK_JUDGE_MODEL",
        "MASK_JUDGE_TIMEOUT_SECONDS",
        "MASK_JUDGE_CONTEXT_CHARS",
    ] {
        std::env::remove_var(key);
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn nonsense_environment_values_are_ignored() {
    let _guard = env_lock();
    let isolated = isolate("nonsense.toml");
    std::env::set_var("MASK_SESSION_CAPACITY", "0");
    std::env::set_var("MASK_JUDGE_TIMEOUT_SECONDS", "0");
    std::env::set_var("MASK_DICTIONARY", "   ");

    let config = Config::load(None).expect("load");
    assert_eq!(config.session_capacity, Config::default().session_capacity);
    assert_eq!(
        config.judge.timeout_seconds,
        Config::default().judge.timeout_seconds
    );
    assert!(config.dictionary_path.is_none());

    for key in [
        "MASK_SESSION_CAPACITY",
        "MASK_JUDGE_TIMEOUT_SECONDS",
        "MASK_DICTIONARY",
        "MASK_CONFIG",
    ] {
        std::env::remove_var(key);
    }
    let _ = std::fs::remove_file(&isolated);
}

/// The 1.x variables are gone with the gateway: set them and the config must not
/// move, because nothing reads them any more.
#[test]
fn gateway_environment_variables_have_no_effect() {
    let _guard = env_lock();
    let isolated = isolate("stale.toml");
    std::env::set_var("MASK_LEAK_GATE", "warn");
    std::env::set_var("MASK_UPSTREAM_API_KEY", "sk-env");
    std::env::set_var("MASK_GATEWAY_TOKEN", "env-token");
    std::env::set_var("MASK_AGENT_HOST_GUARD", "0");

    let config = Config::from_env();
    assert_eq!(config.session_capacity, Config::default().session_capacity);
    assert!(config.use_ner);
    assert!(!config.judge.is_configured());

    for key in [
        "MASK_LEAK_GATE",
        "MASK_UPSTREAM_API_KEY",
        "MASK_GATEWAY_TOKEN",
        "MASK_AGENT_HOST_GUARD",
        "MASK_CONFIG",
    ] {
        std::env::remove_var(key);
    }
    let _ = std::fs::remove_file(&isolated);
}

#[test]
fn mask_config_env_selects_the_file() {
    let _guard = env_lock();
    let path = temp_path("file.toml");
    std::fs::write(&path, "[session]\ncapacity = 33\n").expect("write");
    std::env::set_var("MASK_CONFIG", &path);

    let config = Config::load(None).expect("load");
    assert_eq!(config.session_capacity, 33);

    std::env::remove_var("MASK_CONFIG");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn the_operator_config_directory_outranks_the_working_directory() {
    // The real file belongs in the operator's config directory, outside any
    // checkout an agent writes to. This pins that precedence without ever
    // writing a config into the checkout.
    let _guard = env_lock();
    let mut dir = std::env::temp_dir();
    dir.push(format!("mask-xdg-{}", std::process::id()));
    let mask_dir = dir.join("mask");
    std::fs::create_dir_all(&mask_dir).expect("mkdir");
    std::fs::write(
        mask_dir.join(DEFAULT_CONFIG_NAME),
        "[session]\ncapacity = 44\n",
    )
    .expect("write");
    std::env::remove_var("MASK_CONFIG");
    std::env::set_var("XDG_CONFIG_HOME", &dir);

    assert_eq!(
        mask::config::user_config_path(),
        Some(mask_dir.join(DEFAULT_CONFIG_NAME))
    );
    let config = Config::load(None).expect("load");
    assert_eq!(
        config.session_capacity, 44,
        "the user config is the one that is read"
    );

    std::env::remove_var("XDG_CONFIG_HOME");
    let _ = std::fs::remove_dir_all(&dir);
}
