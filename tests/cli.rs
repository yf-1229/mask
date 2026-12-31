//! CLI tests: pure rendering plus the real binary.
//!
//! `mask check` must work with no network at all (detection only), the quick
//! mask contract is one-way, and the output gate is what refuses to write a
//! value that masking missed.

mod common;

use std::process::{Command, Stdio};

use mask::cli::{masked_path, render_check};
use mask::detect::detect;
use mask::detect::dictionary::UserDictionary;
use mask::types::EntityType;

/// An empty config, so a test never reads the machine's own: a 1.x file in the
/// operator's config directory is refused by name (as it should be), and that
/// refusal is not what these tests are about.
fn isolated_config() -> &'static std::path::Path {
    static CONFIG: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| common::temp_file("isolated-cli.toml", ""))
        .as_path()
}

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mask"));
    command.env("MASK_CONFIG", isolated_config());
    command
}

fn run(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    binary()
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("cannot run mask")
}

fn text(output: &std::process::Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

// --- rendering ---------------------------------------------------------------

#[test]
fn render_check_counts_entities() {
    let text = "山田太郎さんと090-1234-5678";
    let dictionary = UserDictionary::from_terms([("山田太郎".to_string(), EntityType::Person)]);
    let result = detect(text, Some(&dictionary), None);
    let rendered = render_check("⟦人名1⟧さんと⟦電話2⟧", &result, false);
    assert!(rendered.contains("2 entities"), "{rendered}");
    assert!(rendered.contains("人名 1"), "{rendered}");
    assert!(rendered.contains("電話 1"), "{rendered}");
    assert!(!rendered.contains('\u{1b}'), "{rendered}");
}

#[test]
fn render_check_handles_an_empty_result() {
    let result = detect("こんにちは", None, None);
    let rendered = render_check("こんにちは", &result, false);
    assert!(rendered.contains("0 entities"), "{rendered}");
    assert!(rendered.contains("nothing found"), "{rendered}");
}

#[test]
fn the_masked_path_keeps_the_extension_and_never_the_original() {
    assert_eq!(
        masked_path(std::path::Path::new("notes.md")),
        std::path::PathBuf::from("notes_masked.md")
    );
    assert_eq!(
        masked_path(std::path::Path::new("dir/report")),
        std::path::PathBuf::from("dir/report_masked")
    );
}

// --- check -------------------------------------------------------------------

#[test]
fn binary_check_masks_from_the_argument() {
    let output = binary()
        .args(["check", "--no-color", "山田太郎さんと090-1234-5678の件"])
        .output()
        .expect("cannot run mask");
    assert!(output.status.success());
    let (stdout, stderr) = text(&output);
    assert!(stdout.contains('⟦'), "stdout: {stdout}");
    assert!(!stdout.contains("090-1234-5678"), "stdout: {stdout}");
    assert!(stderr.contains("2 entities"), "stderr: {stderr}");
}

/// A key-shaped string is not something any detector claims. It leaves as a
/// pseudonym, and the counts still name it, so the report says the net was used
/// instead of pretending the detector caught it.
#[test]
fn binary_check_masks_what_the_detectors_could_not_vouch_for() {
    let output = binary()
        .args([
            "check",
            "--no-color",
            "--json",
            "api_key=ghp_A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvWx",
        ])
        .output()
        .expect("cannot run mask");
    assert!(output.status.success());
    let (stdout, stderr) = text(&output);
    assert!(!stdout.contains("ghp_A1b2"), "stdout: {stdout}");
    assert!(stdout.contains("⟦秘密"), "stdout: {stdout}");
    let counts: serde_json::Value = serde_json::from_str(stderr.trim()).expect("one json line");
    assert_eq!(counts["suspicions"], 1, "{stderr}");
    assert_eq!(counts["by_type"]["secret"], 1, "{stderr}");
}

/// `--strict` is the same gate `mask audit --strict` gives a docs CI: a likely
/// miss in the text turns the exit code into 1.
#[test]
fn binary_check_strict_exits_1_on_a_likely_miss() {
    let output = binary()
        .args([
            "check",
            "--no-color",
            "--strict",
            "api_key=ghp_A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvWx",
        ])
        .output()
        .expect("cannot run mask");
    assert_eq!(output.status.code(), Some(1));
    let (stdout, stderr) = text(&output);
    // The masked text is still printed; the gate only moves the exit code.
    assert!(!stdout.contains("ghp_A1b2"), "stdout: {stdout}");
    assert!(stderr.contains("--strict"), "stderr: {stderr}");
}

#[test]
fn binary_check_strict_passes_when_nothing_is_suspicious() {
    let output = binary()
        .args([
            "check",
            "--no-color",
            "--strict",
            "山田太郎さんと090-1234-5678の件",
        ])
        .output()
        .expect("cannot run mask");
    assert!(output.status.success());
    let (stdout, _) = text(&output);
    assert!(stdout.contains('⟦'), "stdout: {stdout}");
}

#[test]
fn binary_check_explain_names_the_rule_without_changing_the_output() {
    let output = binary()
        .args([
            "check",
            "--no-color",
            "--explain",
            "山田太郎さんに確認。佐藤花子も来る。",
        ])
        .output()
        .expect("cannot run mask");
    assert!(output.status.success());
    let (stdout, stderr) = text(&output);
    // Detection output is the same masked text; --explain adds stderr only.
    assert!(stdout.contains('⟦'), "stdout: {stdout}");
    assert!(!stdout.contains("山田太郎"), "stdout: {stdout}");
    assert!(stderr.contains("[explain]"), "stderr: {stderr}");
    assert!(stderr.contains("ner"), "stderr: {stderr}");
}

#[test]
fn binary_check_omits_explain_by_default() {
    let output = binary()
        .args(["check", "--no-color", "山田太郎さん"])
        .output()
        .expect("cannot run mask");
    assert!(output.status.success());
    let (_, stderr) = text(&output);
    assert!(!stderr.contains("[explain]"), "stderr: {stderr}");
}

#[test]
fn binary_check_explain_is_the_opt_in_for_raw_values() {
    let plain = binary()
        .args(["check", "--no-color", "山田太郎さん"])
        .output()
        .expect("cannot run mask");
    let (_, plain_stderr) = text(&plain);
    assert!(!plain_stderr.contains("山田太郎"), "{plain_stderr}");

    let explained = binary()
        .args(["check", "--no-color", "--explain", "山田太郎さん"])
        .output()
        .expect("cannot run mask");
    assert!(explained.status.success());
    let (stdout, stderr) = text(&explained);
    assert!(stdout.contains('⟦'), "{stdout}");
    assert!(!stdout.contains("山田太郎"), "{stdout}");
    assert!(stderr.contains("raw values (local only)"), "{stderr}");
    assert!(stderr.contains("山田太郎"), "{stderr}");
}

#[test]
fn binary_check_reads_stdin() {
    use std::io::Write;

    let mut child = binary()
        .args(["check", "--no-color"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot run mask");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all("電話は090-1234-5678です".as_bytes())
        .expect("write");
    let output = child.wait_with_output().expect("wait");
    assert!(output.status.success());
    let (stdout, _) = text(&output);
    assert!(!stdout.contains("090-1234-5678"), "{stdout}");
    assert!(stdout.contains("⟦"), "{stdout}");
}

#[test]
fn binary_check_exits_zero_even_when_pii_is_found() {
    // Detection is the tool working, not failing.
    let output = binary()
        .args(["check", "--no-color", "090-1234-5678"])
        .output()
        .expect("cannot run mask");
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn binary_reports_a_missing_config_file() {
    let output = binary()
        .args(["--config", "/nonexistent/mask.toml", "check", "x"])
        .output()
        .expect("cannot run mask");
    assert_eq!(output.status.code(), Some(1));
    let (_, stderr) = text(&output);
    assert!(stderr.contains("config file not found"), "{stderr}");
}

// --- the CLI's own surface ---------------------------------------------------

#[test]
fn binary_help_lists_the_cli_entrances() {
    let output = binary().arg("--help").output().expect("cannot run mask");
    let (stdout, _) = text(&output);
    for expected in ["check", "audit", "dict", "setup", "restore", "update"] {
        assert!(stdout.contains(expected), "{expected} missing: {stdout}");
    }
    // The gateway's commands are gone, and the help says nothing about them.
    for gone in ["serve", "chat", "status", "session"] {
        assert!(
            !stdout
                .lines()
                .any(|line| line.trim_start().starts_with(gone)),
            "{gone} should not be a command: {stdout}"
        );
    }
}

#[test]
fn a_removed_subcommand_explains_itself_instead_of_masking_the_word() {
    for (name, needle) in [
        ("serve", "removed in 2.0"),
        ("chat", "removed in 2.0"),
        ("status", "removed in 2.0"),
        ("session", "removed in 2.0"),
    ] {
        let output = binary()
            .args(["--no-color", name])
            .stdin(Stdio::null())
            .output()
            .expect("cannot run mask");
        assert_eq!(output.status.code(), Some(2), "{name}");
        let (stdout, stderr) = text(&output);
        assert!(stdout.is_empty(), "{name} masked the word: {stdout}");
        assert!(stderr.contains(needle), "{name}: {stderr}");
    }
}

#[test]
fn help_lists_the_vault_workflow() {
    let output = binary().arg("--help").output().expect("cannot run mask");
    let (stdout, _) = text(&output);
    assert!(stdout.contains("--vault-path"), "{stdout}");
    assert!(stdout.contains("--allow-agent-host"), "{stdout}");
    assert!(stdout.contains("--copy-unknown"), "{stdout}");
    assert!(stdout.contains("--no-interactive"), "{stdout}");
}

// --- --licenses ---------------------------------------------------------------

#[test]
fn licenses_prints_the_third_party_notices_verbatim_and_exits_zero() {
    let output = binary()
        .arg("--licenses")
        .stdin(Stdio::null())
        .output()
        .expect("cannot run mask");
    assert_eq!(output.status.code(), Some(0), "{:?}", output.status);
    let (stdout, _) = text(&output);
    // The output is the repository's THIRD_PARTY_NOTICES.md, byte for byte.
    let notices = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/THIRD_PARTY_NOTICES.md"
    ))
    .expect("cannot read THIRD_PARTY_NOTICES.md");
    assert_eq!(stdout, notices);
    // The IPADIC attribution and its NO WARRANTY section, and Lindera's MIT
    // notice, are all in there.
    assert!(stdout.contains("Nara Institute of Science"), "{stdout}");
    assert!(stdout.contains("NO WARRANTY"), "{stdout}");
    assert!(stdout.contains("MIT License"), "{stdout}");
    assert!(
        stdout.contains("Copyright (c) 2019 by the project authors."),
        "{stdout}"
    );
}

#[test]
fn help_lists_the_licenses_flag() {
    let output = binary().arg("--help").output().expect("cannot run mask");
    let (stdout, _) = text(&output);
    assert!(stdout.contains("--licenses"), "{stdout}");
}

// --- the output gate ---------------------------------------------------------

/// A value the session detected must not survive into what the command writes.
///
/// The surviving copy here sits inside a `keep` window the dictionary
/// registers: the masking layer leaves a kept window visible by design, so the
/// value the session bound at its other occurrence stays in the text while
/// the ASCII form is masked and bound. (Notation variants no longer survive:
/// the normalized-view detection masks a full-width or otherwise disguised
/// rendering directly, so the backstop is pinned here through the keep
/// window, the one place masking deliberately stays out of.) The gate knows
/// nothing about keep windows, so the output is refused instead of written —
/// which is exactly the guarantee the outbound leak gate used to give.
#[test]
fn the_output_gate_refuses_a_value_that_survived_masking() {
    let dir = common::temp_dir("gate-check");
    let dictionary = common::dict_file(&[("tanaka@example.com (個人)", "keep")]);
    let config = common::config_file("gate.toml", &dictionary, "");

    let output = run(
        &dir,
        &[
            "--no-color",
            "--config",
            config.to_str().expect("path"),
            "check",
            "連絡先は tanaka@example.com です。個人連絡: tanaka@example.com (個人)",
        ],
    );
    assert_eq!(output.status.code(), Some(1), "the gate must fail closed");
    let (stdout, stderr) = text(&output);
    assert!(
        stdout.is_empty(),
        "nothing may be written when the gate fires: {stdout}"
    );
    assert!(stderr.contains("[output gate]"), "{stderr}");
    assert!(stderr.contains(":1"), "the report names the line: {stderr}");
    assert!(stderr.contains("value sha256:"), "{stderr}");
    // The report never repeats the value it is reporting.
    assert!(!stderr.contains("tanaka"), "{stderr}");
    assert!(!stderr.contains("ｔａｎａｋａ"), "{stderr}");
}

#[test]
fn a_clean_run_is_not_gated() {
    let dir = common::temp_dir("gate-clean");
    let dictionary = common::dict_file(&[("ABC123", "org")]);
    let config = common::config_file("gate.toml", &dictionary, "");
    let output = run(
        &dir,
        &[
            "--no-color",
            "--config",
            config.to_str().expect("path"),
            "check",
            "連絡先は ABC123 です",
        ],
    );
    assert_eq!(output.status.code(), Some(0));
    let (stdout, stderr) = text(&output);
    assert!(stdout.contains('⟦'), "{stdout}");
    assert!(!stderr.contains("[output gate]"), "{stderr}");
}

// --- quick mask --------------------------------------------------------------

mod quick {
    use std::process::Stdio;

    use mask::cli::{resolve_quick_input, QuickFlags, QuickInput};

    use super::{binary, run};

    fn arg_list(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn resolve_quick_input_distinguishes_files_text_and_stdin() {
        let dir = crate::common::temp_dir("resolve-quick");
        let file = dir.join("notes.md");
        std::fs::write(&file, "x").expect("write");

        assert_eq!(
            resolve_quick_input(&arg_list(&[]), &QuickFlags::default()).expect("stdin"),
            QuickInput::Stdin
        );
        assert_eq!(
            resolve_quick_input(&arg_list(&["-"]), &QuickFlags::default()).expect("stdin"),
            QuickInput::Stdin
        );
        assert_eq!(
            resolve_quick_input(
                &arg_list(&[file.to_str().expect("path")]),
                &QuickFlags::default()
            )
            .expect("file"),
            QuickInput::Files(vec![file.clone()])
        );
        assert_eq!(
            resolve_quick_input(&arg_list(&["090-1234-5678"]), &QuickFlags::default())
                .expect("text"),
            QuickInput::Text {
                text: "090-1234-5678".to_string(),
                missing_path: true
            }
        );
    }

    #[test]
    fn text_flag_overrides_the_file_lookup() {
        let dir = crate::common::temp_dir("quick-text-flag");
        let file = dir.join("notes.md");
        std::fs::write(&file, "x").expect("write");
        let flags = QuickFlags {
            text: true,
            ..QuickFlags::default()
        };
        assert_eq!(
            resolve_quick_input(&arg_list(&[file.to_str().expect("path")]), &flags).expect("text"),
            QuickInput::Text {
                text: file.to_str().expect("path").to_string(),
                missing_path: false
            }
        );
    }

    #[test]
    fn only_a_path_shaped_argument_earns_the_missing_file_note() {
        assert!(mask::cli::looks_like_a_path("notes.md"));
        assert!(mask::cli::looks_like_a_path("./notes"));
        assert!(mask::cli::looks_like_a_path("a/b"));
        assert!(!mask::cli::looks_like_a_path("山田太郎さんに連絡"));
        assert!(!mask::cli::looks_like_a_path("090-1234-5678"));
    }

    #[test]
    fn quick_mask_reports_a_path_that_does_not_exist() {
        let dir = crate::common::temp_dir("quick-missing");
        let output = run(&dir, &["--no-color", "notes.md"]);
        assert_eq!(output.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stderr.contains("no such file"), "{stderr}");
    }

    #[test]
    fn file_only_flags_are_refused_for_text_and_stdin() {
        let dir = crate::common::temp_dir("quick-flags");
        let output = run(&dir, &["--no-color", "--force", "090-1234-5678"]);
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stderr.contains("apply to files only"), "{stderr}");
    }

    #[test]
    fn strict_exits_one_on_a_likely_miss() {
        let dir = crate::common::temp_dir("quick-strict");
        let config = crate::common::temp_file("quick-strict.toml", "[mask]\nuse_ner = false\n");

        let lenient = run(
            &dir,
            &[
                "--no-color",
                "--config",
                config.to_str().expect("path"),
                "鈴木一郎様へ",
            ],
        );
        assert_eq!(lenient.status.code(), Some(0));
        let stderr = String::from_utf8_lossy(&lenient.stderr).to_string();
        assert!(stderr.contains("suspicious      1"), "{stderr}");

        let strict = run(
            &dir,
            &[
                "--no-color",
                "--strict",
                "--config",
                config.to_str().expect("path"),
                "鈴木一郎様へ",
            ],
        );
        assert_eq!(strict.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&strict.stderr).to_string();
        assert!(stderr.contains("--strict"), "{stderr}");
    }

    /// A terminal nobody is watching is not a question. `cargo test` runs from
    /// an interactive shell, so a child started here inherits a controlling
    /// terminal: if the confirmer asked on it, this test would hang rather than
    /// fail. The prompt belongs to the human holding the terminal, so an
    /// unattended run takes the fail-closed answer and says so.
    #[test]
    fn an_unattended_run_masks_an_ambiguous_candidate_instead_of_asking() {
        let dir = crate::common::temp_dir("quick-unattended");
        let output = run(&dir, &["--no-color", "鈴木一郎様へ"]);
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(stdout.contains('⟦'), "{stdout}");
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stderr.contains("masked fail-closed: 1"), "{stderr}");
        assert!(!stderr.contains("[y] mask"), "{stderr}");
    }

    #[test]
    fn quick_mask_refuses_a_name_that_only_a_later_file_binds() {
        // The per-file name gate runs against the bindings current at that
        // moment, so a value first bound by a LATER file can sit in an EARLIER
        // file's name. The delivery-time re-check (the run-4 finding
        // name-gate-checked-before-the-value-is-bound, quick-mask half) must
        // catch it before the run reports success.
        let dir = crate::common::temp_dir("quick-name-gate");
        let dictionary = crate::common::dict_file(&[("山田太郎", "person")]);
        let config = crate::common::config_file("quick-name-gate.toml", &dictionary, "");
        // Processed first, while nothing is bound yet: its NAME carries the
        // value but its content does not.
        std::fs::write(dir.join("A-山田太郎.txt"), "just a note\n").expect("write");
        // Processed second: its content binds the value.
        std::fs::write(dir.join("b.txt"), "山田太郎さんへ。\n").expect("write");

        let output = binary()
            .current_dir(&dir)
            .args(["--no-color", "--config"])
            .arg(&config)
            .args(["A-山田太郎.txt", "b.txt"])
            .stdin(Stdio::null())
            .output()
            .expect("cannot run mask");
        assert_eq!(
            output.status.code(),
            Some(1),
            "the delivery-time re-check refuses: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let (stdout, stderr) = super::text(&output);
        assert!(stdout.is_empty(), "{stdout}");
        assert!(stderr.contains("[output gate]"), "{stderr}");
        assert!(stderr.contains("delete"), "{stderr}");
        // The bail is non-destructive: the file was already written, and the
        // message says to delete it rather than silently removing files.
        assert!(dir.join("A-山田太郎_masked.txt").exists());
    }

    #[test]
    fn quick_mask_writes_a_masked_file_and_leaves_the_original_alone() {
        let dir = crate::common::temp_dir("quick-file");
        let original = dir.join("notes.md");
        let text = "山田太郎さんへ。電話090-1234-5678。\n";
        std::fs::write(&original, text).expect("write");

        let output = run(&dir, &["--no-color", "notes.md"]);
        assert_eq!(output.status.code(), Some(0));
        assert_eq!(
            std::fs::read_to_string(&original).expect("original"),
            text,
            "the original is never modified"
        );
        let masked = std::fs::read_to_string(dir.join("notes_masked.md")).expect("masked");
        assert!(masked.contains('⟦'), "{masked}");
        assert!(!masked.contains("090-1234-5678"), "{masked}");
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stderr.contains("one-way"), "{stderr}");
    }

    #[test]
    fn quick_mask_refuses_to_overwrite_without_force() {
        let dir = crate::common::temp_dir("quick-refuse");
        std::fs::write(dir.join("notes.md"), "電話090-1234-5678\n").expect("write");
        std::fs::write(dir.join("notes_masked.md"), "stale\n").expect("write");

        let output = run(&dir, &["--no-color", "notes.md"]);
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(
            std::fs::read_to_string(dir.join("notes_masked.md")).expect("stale"),
            "stale\n"
        );

        let forced = run(&dir, &["--no-color", "--force", "notes.md"]);
        assert_eq!(forced.status.code(), Some(0));
        let masked = std::fs::read_to_string(dir.join("notes_masked.md")).expect("masked");
        assert!(masked.contains('⟦'), "{masked}");
    }

    #[cfg(unix)]
    #[test]
    fn a_masked_file_is_committed_owner_only_over_a_loose_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::common::temp_dir("quick-mode");
        std::fs::write(dir.join("notes.md"), "電話090-1234-5678\n").expect("write");
        let target = dir.join("notes_masked.md");
        std::fs::write(&target, "stale\n").expect("write");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o666)).expect("chmod");

        let output = run(&dir, &["--no-color", "--force", "notes.md"]);
        assert_eq!(output.status.code(), Some(0));
        let mode = std::fs::metadata(&target)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the masked copy is owner-only");
    }

    #[test]
    fn quick_mask_prints_the_masked_text_with_stdout() {
        let dir = crate::common::temp_dir("quick-stdout");
        std::fs::write(dir.join("notes.md"), "電話090-1234-5678\n").expect("write");
        let output = run(&dir, &["--no-color", "--stdout", "notes.md"]);
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(stdout.contains('⟦'), "{stdout}");
        assert!(!dir.join("notes_masked.md").exists());
    }

    #[test]
    fn quick_mask_masks_a_string_like_check() {
        let dir = crate::common::temp_dir("quick-string");
        let output = run(&dir, &["--no-color", "090-1234-5678"]);
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(!stdout.contains("090-1234-5678"), "{stdout}");
        assert!(stdout.contains("⟦電話"), "{stdout}");
    }

    #[test]
    fn quick_mask_reads_stdin() {
        use std::io::Write;

        let dir = crate::common::temp_dir("quick-stdin");
        let mut child = binary()
            .current_dir(&dir)
            .args(["--no-color", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot run mask");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all("電話090-1234-5678".as_bytes())
            .expect("write");
        let output = child.wait_with_output().expect("wait");
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(stdout.contains('⟦'), "{stdout}");
        assert!(stderr.contains("stdin → stdout"), "{stderr}");
    }

    #[test]
    fn a_subcommand_name_wins_and_a_path_still_reaches_file_mode() {
        let dir = crate::common::temp_dir("quick-shadow");
        std::fs::write(dir.join("check"), "電話090-1234-5678\n").expect("write");

        // `./check` is a path, not the `check` command: file mode.
        let as_file = run(&dir, &["--no-color", "./check"]);
        assert_eq!(as_file.status.code(), Some(0));
        let masked = std::fs::read_to_string(dir.join("check_masked")).expect("masked file");
        assert!(masked.contains('⟦'), "{masked}");

        // `mask check '…'` is still the dry run, and writes nothing.
        let subcommand = run(&dir, &["--no-color", "check", "090-1234-5678"]);
        assert_eq!(subcommand.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&subcommand.stdout).to_string();
        assert!(stdout.contains('⟦'), "stdout: {stdout}");
        assert!(!dir.join("check_check_masked").exists());
    }

    #[test]
    fn quick_mask_with_no_input_explains_itself() {
        let dir = crate::common::temp_dir("quick-empty");
        let output = run(&dir, &["--no-color"]);
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        // `/dev/null` is a pipe: the run reads stdin, finds nothing, and says
        // how to give it something.
        assert!(stderr.contains("no input"), "{stderr}");
        assert!(stderr.contains("mask < notes.md"), "{stderr}");
    }

    /// `mask < notes.md`, the form the help advertises: no positional argument,
    /// stdin is a pipe.
    #[test]
    fn a_pipe_with_no_argument_is_read_as_stdin() {
        use std::io::Write;

        let dir = crate::common::temp_dir("quick-pipe");
        let mut child = binary()
            .current_dir(&dir)
            .arg("--no-color")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("cannot run mask");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all("電話090-1234-5678".as_bytes())
            .expect("write");
        let output = child.wait_with_output().expect("wait");
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        assert!(!stdout.contains("090-1234-5678"), "{stdout}");
        assert!(stdout.contains('⟦'), "{stdout}");
    }

    /// The gate reads the name the run would create, not only the bytes it would
    /// write: `mask 山田太郎.md` used to produce `山田太郎_masked.md`, exit 0 and
    /// print no gate line, so the value travelled in the file name.
    #[test]
    fn a_gated_quick_mask_never_writes_the_value_into_a_name() {
        let dir = crate::common::temp_dir("quick-name-gate");
        std::fs::write(dir.join("090-1234-5678.md"), "電話090-1234-5678\n").expect("write");

        let output = run(&dir, &["--no-color", "090-1234-5678.md"]);
        assert_eq!(output.status.code(), Some(1));
        let (stdout, stderr) = crate::text(&output);
        assert!(stderr.contains("[output gate]"), "{stderr}");
        assert!(
            !dir.join("090-1234-5678_masked.md").exists(),
            "the gate must not leave a file behind"
        );
        // The report carries a hash, never the value or the name that holds it.
        assert!(!stderr.contains("090-1234-5678"), "{stderr}");
        assert!(stdout.is_empty(), "{stdout}");
    }

    /// The gate fires before the file is written, so a masked file that still
    /// carries a real value never reaches the disk. The surviving value is the
    /// copy inside the dictionary's `keep` window — masking leaves a kept window
    /// visible by design, so the address the email rule masked and bound at its
    /// other occurrence survives (the same backstop as
    /// `the_output_gate_refuses_a_value_that_survived_masking`).
    #[test]
    fn a_gated_quick_mask_writes_no_file() {
        let dir = crate::common::temp_dir("quick-gate");
        let dictionary = crate::common::dict_file(&[("tanaka@example.com (個人)", "keep")]);
        let config = crate::common::config_file("quick-gate.toml", &dictionary, "");
        std::fs::write(
            dir.join("notes.txt"),
            "連絡先は tanaka@example.com です。個人連絡: tanaka@example.com (個人)\n",
        )
        .expect("write");

        let output = run(
            &dir,
            &[
                "--no-color",
                "--config",
                config.to_str().expect("path"),
                "notes.txt",
            ],
        );
        assert_eq!(output.status.code(), Some(1));
        assert!(
            !dir.join("notes_masked.txt").exists(),
            "the gate must not leave a file behind"
        );
    }
}
