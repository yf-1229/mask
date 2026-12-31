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

/// Boundary values (zero capacity, zero timeout) are refused, not silently
/// ignored: an ignored boundary would quietly run with the default posture.
/// This is a deliberate behavior change from the pre-adversarial-round 2
/// "ignore nonsense" rule — the assertion was strengthened, not relaxed.
#[test]
fn boundary_environment_values_are_refused_not_ignored() {
    let _guard = env_lock();
    let isolated = isolate("nonsense.toml");
    std::env::set_var("MASK_SESSION_CAPACITY", "0");
    assert!(Config::load(None).is_err(), "capacity 0 must be refused");
    std::env::remove_var("MASK_SESSION_CAPACITY");
    std::env::set_var("MASK_JUDGE_TIMEOUT_SECONDS", "0");
    assert!(Config::load(None).is_err(), "timeout 0 must be refused");
    std::env::remove_var("MASK_JUDGE_TIMEOUT_SECONDS");

    // A blank path override is still a no-op: no path is named.
    std::env::set_var("MASK_DICTIONARY", "   ");
    let config = Config::load(None).expect("load");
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

    let config = Config::from_env().expect("from_env");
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

/// Isolate the operator's own config (HOME and XDG_CONFIG_HOME point at empty
/// scratch directories) and remove MASK_CONFIG, so the working-directory branch
/// of the resolution is the one under test. Returns the previous values to
/// restore.
fn isolate_operator_config(name: &str) -> (Option<String>, Option<String>) {
    let home = temp_path(name);
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).expect("mkdir");
    let previous_home = std::env::var("HOME").ok();
    let previous_xdg = std::env::var("XDG_CONFIG_HOME").ok();
    std::env::set_var("HOME", &home);
    std::env::set_var("XDG_CONFIG_HOME", home.join("xdg"));
    std::env::remove_var("MASK_CONFIG");
    (previous_home, previous_xdg)
}

fn restore_operator_config(previous: (Option<String>, Option<String>)) {
    match previous.0 {
        Some(value) => std::env::set_var("HOME", value),
        None => std::env::remove_var("HOME"),
    }
    match previous.1 {
        Some(value) => std::env::set_var("XDG_CONFIG_HOME", value),
        None => std::env::remove_var("XDG_CONFIG_HOME"),
    }
}

#[test]
fn a_working_directory_config_is_refused_not_loaded() {
    // The run-4 finding dictionary-keep-unmask-via-config-provenance: a config
    // an agent planted in a checkout chose the dictionary (its `keep` lines
    // leave real values visible in every later run, invisible to the output
    // gate) and the judge command (which receives real candidate values on
    // stdin). The working-directory file is now a loud refusal with the
    // migration path — and the same file loads when the operator names it
    // explicitly, which is the trust decision the provenance bound records.
    let _guard = env_lock();
    let previous = isolate_operator_config("cwd-config-home");
    let dir = temp_path("cwd-config");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let local = dir.join(DEFAULT_CONFIG_NAME);
    std::fs::write(&local, "[session]\ncapacity = 77\n").expect("write");

    let previous_cwd = std::env::current_dir().expect("cwd");
    std::env::set_current_dir(&dir).expect("chdir");
    let refused = Config::load(None);
    let target = mask::cli::setup_target(None);
    std::env::set_current_dir(&previous_cwd).expect("restore cwd");

    let message = format!("{:#}", refused.unwrap_err());
    assert!(message.contains("refusing to load"), "{message}");
    assert!(message.contains("--config"), "{message}");
    let message = target.unwrap_err().to_string();
    assert!(message.contains("refusing to write"), "{message}");

    // The same file, named explicitly, is the operator's choice and loads.
    let loaded = Config::load(Some(&local)).expect("the explicit path loads");
    assert_eq!(loaded.session_capacity, 77);
    let target = mask::cli::setup_target(Some(&local)).expect("the explicit target");
    assert_eq!(target, local);

    restore_operator_config(previous);
    let _ = std::fs::remove_dir_all(&dir);
}

// --- adversarial round 2, category C17: boundary env values must be refused --

/// `MASK_SESSION_CAPACITY=0` must be refused, not silently ignored (an
/// ignored boundary would quietly run with the default capacity).
#[test]
fn adversarial2_c17_env_capacity_zero_is_refused() {
    let _guard = env_lock();
    let isolated = isolate("adv2-cap0.toml");
    std::env::set_var("MASK_SESSION_CAPACITY", "0");
    assert!(
        Config::load(None).is_err(),
        "MASK_SESSION_CAPACITY=0 must be refused"
    );
    std::env::remove_var("MASK_SESSION_CAPACITY");
    std::env::remove_var("MASK_CONFIG");
    let _ = std::fs::remove_file(&isolated);
}

/// A non-numeric capacity is an operator typo: refuse it too, never ignore it.
#[test]
fn adversarial2_c17_env_capacity_garbage_is_refused() {
    let _guard = env_lock();
    let isolated = isolate("adv2-capx.toml");
    std::env::set_var("MASK_SESSION_CAPACITY", "12x");
    assert!(
        Config::load(None).is_err(),
        "a non-numeric MASK_SESSION_CAPACITY must be refused"
    );
    assert!(Config::from_env().is_err());
    // A valid value still applies (control).
    std::env::set_var("MASK_SESSION_CAPACITY", "7");
    let config = Config::load(None).expect("valid capacity applies");
    assert_eq!(config.session_capacity, 7);
    std::env::remove_var("MASK_SESSION_CAPACITY");
    std::env::remove_var("MASK_CONFIG");
    let _ = std::fs::remove_file(&isolated);
}

/// The numeric timeout overrides follow the same rule: zero, negative and
/// non-numeric values are refused instead of silently keeping the default.
#[test]
fn adversarial2_c17_env_timeout_boundaries_are_refused() {
    let _guard = env_lock();
    let isolated = isolate("adv2-timeout.toml");
    for (key, bad) in [
        ("MASK_JUDGE_TIMEOUT_SECONDS", "0"),
        ("MASK_JUDGE_TIMEOUT_SECONDS", "-1"),
        ("MASK_JUDGE_TIMEOUT_SECONDS", "abc"),
        ("MASK_STRUCTURE_TIMEOUT_SECONDS", "0"),
        ("MASK_STRUCTURE_TIMEOUT_SECONDS", "nan"),
    ] {
        std::env::set_var(key, bad);
        assert!(Config::load(None).is_err(), "{key}={bad:?} must be refused");
        std::env::remove_var(key);
    }
    // A valid value still applies (control).
    std::env::set_var("MASK_JUDGE_TIMEOUT_SECONDS", "2.5");
    let config = Config::load(None).expect("valid timeout applies");
    assert_eq!(config.judge.timeout_seconds, 2.5);
    std::env::remove_var("MASK_JUDGE_TIMEOUT_SECONDS");
    std::env::remove_var("MASK_CONFIG");
    let _ = std::fs::remove_file(&isolated);
}
