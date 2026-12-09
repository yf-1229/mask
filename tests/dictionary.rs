//! Dictionary lifecycle tests: the file format, the additive merge rule, and
//! the `mask dict` commands.
//!
//! Two properties are pinned here:
//!
//! - a file edit can add coverage, never remove it (the merge is additive);
//! - nothing in the reporting surfaces (`dict check`, the merge report) carries
//!   a term value — counts and line numbers only.

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

use common::{dict_file, temp_file};
use mask::cli::render_dict_check;
use mask::detect::dictionary::{append_or_update, AddOutcome, ParseReport, UserDictionary};
use mask::session::Session;
use mask::types::EntityType;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mask"))
}

fn isolated_config() -> std::path::PathBuf {
    temp_file("empty.toml", "")
}

// --- file format -------------------------------------------------------------

#[test]
fn parse_report_names_skipped_lines_without_values() {
    let (dictionary, report) =
        UserDictionary::parse_report("# header\n\n山田太郎\tperson\n謎\tunknown\n壊れた\n");
    assert_eq!(dictionary.size(), 1);
    assert_eq!(report.terms, 1);
    assert_eq!(report.skipped, 2);
    assert_eq!(report.skipped_lines, vec![4, 5]);
}

#[test]
fn parse_accepts_crlf_and_ignores_comments() {
    let dictionary = UserDictionary::parse("# team\r\n山田太郎\tperson\r\n");
    assert_eq!(dictionary.size(), 1);
    assert_eq!(dictionary.get("山田太郎"), Some(EntityType::Person));
}

// --- additive merge ----------------------------------------------------------

#[test]
fn merge_adds_and_retypes_but_never_removes() {
    let mut live = UserDictionary::from_terms([
        ("山田太郎".to_string(), EntityType::Person),
        ("ACME".to_string(), EntityType::Org),
    ]);
    let newer = UserDictionary::from_terms([
        ("山田太郎".to_string(), EntityType::Person),
        ("鈴木一郎".to_string(), EntityType::Person),
        ("ACME".to_string(), EntityType::Location),
    ]);
    let report = live.merge_additive(&newer);
    assert_eq!(report.added, 1);
    assert_eq!(report.updated, 1);
    assert_eq!(report.kept, 0);
    assert_eq!(report.terms, 3);
    assert_eq!(live.get("ACME"), Some(EntityType::Location));
    assert!(report.changed());

    // A later file that dropped every term removes nothing.
    let report = live.merge_additive(&UserDictionary::new());
    assert!(!report.changed());
    assert_eq!(report.kept, 3);
    assert_eq!(report.terms, 3);
    assert_eq!(live.get("山田太郎"), Some(EntityType::Person));
}

#[test]
fn merge_is_idempotent() {
    let mut live = UserDictionary::new();
    let file = UserDictionary::from_terms([("山田太郎".to_string(), EntityType::Person)]);
    assert_eq!(live.merge_additive(&file).added, 1);
    let again = live.merge_additive(&file);
    assert!(!again.changed());
    assert_eq!(again.terms, 1);
}

// --- one run's coverage ------------------------------------------------------

/// The 2.0 shape of "a new term takes effect": every command loads the file
/// when it starts, so the next run sees the addition and the current one cannot
/// see a torn file.
#[test]
fn a_new_term_reaches_the_next_run() {
    let path = dict_file(&[("山田太郎", "person")]);
    let text = "山田太郎と鈴木一郎の件をお願いします";

    let mut first = Session::new(UserDictionary::load(&path).unwrap(), false);
    let (masked, detected) = first.masked(text).unwrap();
    assert!(
        detected.entities.iter().any(|e| e.text == "山田太郎"),
        "the registered term is detected"
    );
    assert!(masked.contains('⟦'), "{masked}");
    assert!(
        masked.contains("鈴木一郎"),
        "precondition: an unregistered name is left alone here: {masked}"
    );

    assert_eq!(
        append_or_update(&path, "鈴木一郎", EntityType::Person).unwrap(),
        AddOutcome::Added
    );
    let mut second = Session::new(UserDictionary::load(&path).unwrap(), false);
    let (masked, _) = second.masked(text).unwrap();
    assert!(
        !masked.contains("鈴木一郎"),
        "the next run did not read the addition: {masked}"
    );
}

/// A configured dictionary that cannot be read is an error, not "no dictionary":
/// running without the operator's terms would quietly mask less than they set up.
#[test]
fn a_missing_dictionary_file_is_an_error() {
    let mut path = std::env::temp_dir();
    path.push(format!("mask-test-gone-{}.tsv", std::process::id()));
    let _ = fs::remove_file(&path);
    assert!(UserDictionary::load(&path).is_err());
}

// --- writing the file --------------------------------------------------------

#[test]
fn append_or_update_preserves_layout_and_line_endings() {
    let path = temp_file("dict-add.tsv", "# team names\r\n山田太郎\tperson\r\n");
    assert_eq!(
        append_or_update(&path, "鈴木一郎", EntityType::Person).unwrap(),
        AddOutcome::Added
    );
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("# team names"), "{text:?}");
    assert!(text.contains("山田太郎\tperson"), "{text:?}");
    assert!(text.contains("鈴木一郎\tperson"), "{text:?}");
    assert!(
        text.contains("\r\n") && !text.replace("\r\n", "").contains('\n'),
        "CRLF file stays CRLF: {text:?}"
    );

    assert_eq!(
        append_or_update(&path, "山田太郎", EntityType::Org).unwrap(),
        AddOutcome::Updated {
            from: Some(EntityType::Person)
        }
    );
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("山田太郎\torg"), "{text:?}");
    assert!(!text.contains("山田太郎\tperson"), "{text:?}");

    assert_eq!(
        append_or_update(&path, "山田太郎", EntityType::Org).unwrap(),
        AddOutcome::Unchanged
    );
    // parsing the rewritten file agrees with what was written
    assert_eq!(
        UserDictionary::load(&path).unwrap().get("山田太郎"),
        Some(EntityType::Org)
    );
}

#[test]
fn a_spreadsheet_byte_order_mark_is_not_part_of_the_term() {
    let path = temp_file("dict-bom.tsv", "\u{feff}山田太郎\tperson\n");
    let dictionary = UserDictionary::load(&path).unwrap();
    assert_eq!(dictionary.get("山田太郎"), Some(EntityType::Person));
    assert_eq!(
        append_or_update(&path, "山田太郎", EntityType::Person).unwrap(),
        AddOutcome::Unchanged
    );
    assert_eq!(
        append_or_update(&path, "鈴木一郎", EntityType::Person).unwrap(),
        AddOutcome::Added
    );
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.starts_with('\u{feff}'), "BOM preserved: {text:?}");
    assert!(text.contains("鈴木一郎\tperson"), "{text:?}");
}

#[test]
fn append_or_update_refuses_layout_breakers() {
    let path = temp_file("dict-bad.tsv", "");
    for term in ["", "  ", "a\tb", "a\nb", "#comment"] {
        let error = append_or_update(&path, term, EntityType::Person).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{term:?}");
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), "");
}

#[test]
fn append_or_update_creates_a_missing_file() {
    let mut path = std::env::temp_dir();
    path.push(format!("mask-test-missing-{}.tsv", std::process::id()));
    let _ = fs::remove_file(&path);
    assert_eq!(
        append_or_update(&path, "山田太郎", EntityType::Person).unwrap(),
        AddOutcome::Added
    );
    assert!(fs::read_to_string(&path)
        .unwrap()
        .contains("山田太郎\tperson"));
    let _ = fs::remove_file(&path);
}

// --- the rewrite itself ------------------------------------------------------

#[cfg(unix)]
#[test]
fn a_symlinked_dictionary_is_refused_instead_of_replaced() {
    use std::os::unix::fs::symlink;

    // The rewrite used to follow whatever was at the path: a symlink planted at
    // `dictionary.tsv` meant `mask dict add` wrote the operator's terms into
    // some other file, then replaced the link with a regular file.
    let dir = common::temp_dir("dict-symlink");
    let victim = dir.join("victim.txt");
    fs::write(&victim, "untouched\n").unwrap();
    let path = dir.join("terms.tsv");
    symlink(&victim, &path).expect("symlink");

    assert!(append_or_update(&path, "山田太郎", EntityType::Person).is_err());
    assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched\n");
    assert!(fs::symlink_metadata(&path)
        .unwrap()
        .file_type()
        .is_symlink());
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn a_dictionary_rewrite_keeps_the_file_mode_and_leaves_no_temp_behind() {
    use std::os::unix::fs::PermissionsExt;

    let dir = common::temp_dir("dict-mode");
    let path = dir.join("terms.tsv");
    fs::write(&path, "山田太郎\tperson\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

    append_or_update(&path, "鈴木一郎", EntityType::Person).unwrap();

    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640, "a rewrite keeps the operator's mode");
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != "terms.tsv")
        .collect();
    assert!(leftovers.is_empty(), "no temp file left: {leftovers:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn a_new_dictionary_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let dir = common::temp_dir("dict-new-mode");
    let path = dir.join("terms.tsv");
    append_or_update(&path, "山田太郎", EntityType::Person).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "a new dictionary is created owner-only");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn a_planted_temp_name_is_never_written_through() {
    use std::os::unix::fs::symlink;

    // The temp name used to be predictable (`.terms.tsv.<pid>.tmp`), so a
    // symlink planted there received the plaintext and the rename committed it.
    let dir = common::temp_dir("dict-temp");
    let victim = dir.join("victim.txt");
    fs::write(&victim, "untouched\n").unwrap();
    for planted in [
        format!(".terms.tsv.{}.tmp", std::process::id()),
        ".terms.tsv.tmp".to_string(),
    ] {
        symlink(&victim, dir.join(planted)).expect("symlink");
    }
    let path = dir.join("terms.tsv");
    fs::write(&path, "山田太郎\tperson\n").unwrap();

    append_or_update(&path, "鈴木一郎", EntityType::Person).unwrap();

    assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched\n");
    let _ = fs::remove_dir_all(&dir);
}

// --- `mask dict` -------------------------------------------------------------

#[test]
fn cli_dict_add_list_and_check_roundtrip() {
    let path = temp_file("cli-dict.tsv", "山田太郎\tperson\n");
    let config = isolated_config();
    let config = config.to_str().unwrap();

    let output = binary()
        .args([
            "--no-color",
            "--config",
            config,
            "dict",
            "add",
            "鈴木一郎",
            "--type",
            "person",
            "--file",
        ])
        .arg(&path)
        .output()
        .expect("cannot run mask");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("added person"), "{stdout}");
    assert!(stdout.contains("2 terms"), "{stdout}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no [mask].dictionary"),
        "the command says how to wire the file up"
    );
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("山田太郎\tperson"), "{text}");
    assert!(text.contains("鈴木一郎\tperson"), "{text}");

    let output = binary()
        .args(["--no-color", "--config", config, "dict", "list", "--file"])
        .arg(&path)
        .output()
        .expect("cannot run mask");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("山田太郎\tperson"), "{stdout}");
    assert!(stdout.contains("鈴木一郎\tperson"), "{stdout}");

    let output = binary()
        .args(["--no-color", "--config", config, "dict", "check", "--file"])
        .arg(&path)
        .output()
        .expect("cannot run mask");
    assert_eq!(output.status.code(), Some(0));

    fs::write(&path, "山田太郎\tperson\n謎\tunknown\n").unwrap();
    let output = binary()
        .args(["--no-color", "--config", config, "dict", "check", "--file"])
        .arg(&path)
        .output()
        .expect("cannot run mask");
    assert_eq!(
        output.status.code(),
        Some(1),
        "a skipped line must fail the check"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("line 2"), "{stdout}");
    assert!(
        !stdout.contains("謎"),
        "the report must not carry values: {stdout}"
    );
}

#[test]
fn cli_dict_add_refuses_an_unknown_type() {
    let path = temp_file("cli-dict-type.tsv", "");
    let config = isolated_config();
    let output = binary()
        .args([
            "--no-color",
            "--config",
            config.to_str().unwrap(),
            "dict",
            "add",
            "山田太郎",
            "--type",
            "persona",
            "--file",
        ])
        .arg(&path)
        .output()
        .expect("cannot run mask");
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(fs::read_to_string(&path).unwrap(), "");
}

#[test]
fn render_dict_check_keeps_values_out() {
    let report = ParseReport {
        terms: 2,
        skipped: 1,
        skipped_lines: vec![7],
    };
    let text = render_dict_check(Path::new("dictionary.tsv"), &report, false);
    assert!(text.contains("2 terms"), "{text}");
    assert!(text.contains("skipped lines   1"), "{text}");
    assert!(text.contains("line 7"), "{text}");
    assert!(!text.contains('\u{1b}'), "{text}");
}
