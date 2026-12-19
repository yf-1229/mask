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
use mask::detect::dictionary::{
    append_or_update, contained_in, AddOutcome, ParseReport, TermKind, UserDictionary,
};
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
    assert_eq!(
        dictionary.get("山田太郎"),
        Some(TermKind::Entity(EntityType::Person))
    );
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
    assert_eq!(
        live.get("ACME"),
        Some(TermKind::Entity(EntityType::Location))
    );
    assert!(report.changed());

    // A later file that dropped every term removes nothing.
    let report = live.merge_additive(&UserDictionary::new());
    assert!(!report.changed());
    assert_eq!(report.kept, 3);
    assert_eq!(report.terms, 3);
    assert_eq!(
        live.get("山田太郎"),
        Some(TermKind::Entity(EntityType::Person))
    );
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
            from: Some(TermKind::Entity(EntityType::Person))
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
        Some(TermKind::Entity(EntityType::Org))
    );
}

#[test]
fn a_spreadsheet_byte_order_mark_is_not_part_of_the_term() {
    let path = temp_file("dict-bom.tsv", "\u{feff}山田太郎\tperson\n");
    let dictionary = UserDictionary::load(&path).unwrap();
    assert_eq!(
        dictionary.get("山田太郎"),
        Some(TermKind::Entity(EntityType::Person))
    );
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

    // The agent-host gate would fire first under a test harness; the documented
    // override keeps this test on the dictionary write it is about.
    let output = binary()
        .args([
            "--no-color",
            "--allow-agent-host",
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
    // The agent-host gate would fire first under a test harness; the documented
    // override keeps this test on the dictionary write it is about.
    let output = binary()
        .args([
            "--no-color",
            "--allow-agent-host",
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

// --- the keep half -----------------------------------------------------------
//
// The dictionary has two directions. `person` says *mask it*; `keep` says
// *leave it visible*, a claim only a human writes. The tests below pin both the
// claim and its limit: a keep subtracts only what it fully covers.

#[test]
fn parse_reads_keep_as_a_kind_of_its_own() {
    let (dictionary, report) = UserDictionary::parse_report("ののか\tkeep\n山田太郎\tperson\n");
    assert_eq!(report.skipped, 0, "{report:?}");
    assert_eq!(report.terms, 2);
    assert_eq!(dictionary.get("ののか"), Some(TermKind::Keep));
    assert_eq!(
        dictionary.get("山田太郎"),
        Some(TermKind::Entity(EntityType::Person))
    );
    // A reserved word, so no entity type can shadow it and no keep can read as
    // one; a near-miss is a skipped line, not a silent mask.
    assert_eq!(TermKind::from_name("Keep"), None);
    assert_eq!(
        TermKind::from_name("keep").map(|k| k.to_string()),
        Some("keep".into())
    );
}

#[test]
fn scan_returns_only_the_masking_direction() {
    let dictionary = UserDictionary::parse("ののか\tkeep\n山田太郎\tperson\n");
    let found = dictionary.scan("山田太郎とののか");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].text, "山田太郎");
    assert!(dictionary.keep_spans("山田太郎とののか").len() == 1);
}

#[test]
fn keep_spans_are_longest_first_and_never_overlap() {
    let dictionary = UserDictionary::from_terms([
        ("山田".to_string(), TermKind::Keep),
        ("山田太郎".to_string(), TermKind::Keep),
    ]);
    let text = "山田太郎と山田";
    // The longer term takes its window whole; the shorter one still protects the
    // standalone occurrence further along the line.
    assert_eq!(dictionary.keep_spans(text), vec![(0, 12), (15, 21)]);
}

#[test]
fn a_keep_subtracts_only_what_it_fully_covers() {
    let keeps = vec![(0, 6)];
    assert!(contained_in(&keeps, (0, 6)), "the kept span itself");
    assert!(contained_in(&keeps, (3, 6)), "a piece of it");
    assert!(
        !contained_in(&keeps, (0, 12)),
        "a longer span is not covered"
    );
    assert!(
        !contained_in(&keeps, (6, 12)),
        "a span after it is not covered"
    );

    // Fail-closed through detection: keeping a prefix of a rule's span must not
    // unmask the rule's own match.
    let dictionary = UserDictionary::from_terms([("090-1234".to_string(), TermKind::Keep)]);
    let mut session = Session::new(dictionary, false);
    let (masked, _) = session.masked("090-1234-5678にかけ直します").unwrap();
    assert!(
        !masked.contains("090") && !masked.contains("5678"),
        "a partially covered phone stays masked: {masked}"
    );

    // The whole span kept is the one shape that survives.
    let dictionary = UserDictionary::from_terms([("090-1234-5678".to_string(), TermKind::Keep)]);
    let mut session = Session::new(dictionary, false);
    let (masked, _) = session.masked("090-1234-5678にかけ直します").unwrap();
    assert!(
        masked.contains("090-1234-5678"),
        "a fully kept span stays visible: {masked}"
    );
}

#[test]
fn a_kept_term_survives_the_mask() {
    let dictionary = UserDictionary::parse("ののか\tkeep\n山田太郎\tperson\n");
    let mut session = Session::new(dictionary, false);
    let (masked, detected) = session.masked("山田太郎とののか").unwrap();
    assert!(
        detected.entities.iter().all(|e| e.text != "ののか"),
        "a kept term is not a detection: {:?}",
        detected.entities
    );
    assert!(masked.contains('⟦'), "{masked}");
    assert!(masked.contains("ののか"), "the kept term stays: {masked}");
    assert!(!masked.contains("山田太郎"), "{masked}");
}

#[test]
fn merge_treats_a_type_change_into_keep_as_an_update() {
    let mut live = UserDictionary::from_terms([("山田太郎".to_string(), EntityType::Person)]);
    let newer = UserDictionary::parse("山田太郎\tkeep\n");
    let report = live.merge_additive(&newer);
    assert_eq!(report.updated, 1);
    assert_eq!(report.added, 0);
    assert_eq!(live.get("山田太郎"), Some(TermKind::Keep));
    // And back again: a reload can restore the mask direction.
    let report = live.merge_additive(&UserDictionary::parse("山田太郎\tperson\n"));
    assert_eq!(report.updated, 1);
    assert_eq!(
        live.get("山田太郎"),
        Some(TermKind::Entity(EntityType::Person))
    );
}

#[test]
fn append_or_update_writes_and_flips_keep() {
    let path = temp_file("dict-keep.tsv", "山田太郎\tperson\n");
    assert_eq!(
        append_or_update(&path, "ののか", TermKind::Keep).unwrap(),
        AddOutcome::Added
    );
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("ののか\tkeep"), "{text}");

    assert_eq!(
        append_or_update(&path, "山田太郎", TermKind::Keep).unwrap(),
        AddOutcome::Updated {
            from: Some(TermKind::Entity(EntityType::Person))
        }
    );
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("山田太郎\tkeep"), "{text}");
    assert!(!text.contains("\tperson"), "{text}");
}

#[test]
fn cli_dict_add_accepts_keep_and_check_accepts_it_too() {
    let path = temp_file("cli-dict-keep.tsv", "山田太郎\tperson\n");
    let config = isolated_config();
    let config = config.to_str().unwrap();

    // The agent-host gate would fire first under a test harness; the documented
    // override keeps this test on the dictionary write it is about.
    let output = binary()
        .args([
            "--no-color",
            "--allow-agent-host",
            "--config",
            config,
            "dict",
            "add",
            "ののか",
            "--type",
            "keep",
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
    assert!(stdout.contains("added keep"), "{stdout}");
    assert!(fs::read_to_string(&path).unwrap().contains("ののか\tkeep"));

    let output = binary()
        .args(["--no-color", "--config", config, "dict", "list", "--file"])
        .arg(&path)
        .output()
        .expect("cannot run mask");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ののか\tkeep"), "{stdout}");

    let output = binary()
        .args(["--no-color", "--config", config, "dict", "check", "--file"])
        .arg(&path)
        .output()
        .expect("cannot run mask");
    assert_eq!(
        output.status.code(),
        Some(0),
        "a keep line is valid, not a skipped one: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn a_configured_keep_reaches_mask() {
    let path = dict_file(&[("山田太郎", "person"), ("ののか", "keep")]);
    let config = common::config_file("keep.toml", &path, "");
    let output = binary()
        .args(["--no-color", "--config"])
        .arg(config)
        .args(["check", "--explain", "山田太郎とののか"])
        .output()
        .expect("cannot run mask");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains('⟦'), "{stdout}");
    assert!(
        stdout.contains("ののか"),
        "the kept term is left alone: {stdout}"
    );
}

// --- NFKC value identity ------------------------------------------------------
//
// The dictionary shares the crate's value identity — NFKC, the same identity
// binding (`PseudonymMap::assign`) and the output gate use. A registered term
// rendered in another width (half-width katakana, full-width ASCII) is the
// same term: detected and kept identically, at the bytes the text has.

#[test]
fn width_variants_of_a_registered_term_are_detected() {
    let dictionary = UserDictionary::from_terms([
        ("ヤマダ".to_string(), TermKind::Entity(EntityType::Person)),
        ("ABC123".to_string(), TermKind::Entity(EntityType::Person)),
        // A voiced half-width rendering composes across characters (`ﾊﾞ` folds
        // to `バ`, not `ハ` + a loose mark), so it pins the cluster folding.
        ("バンク".to_string(), TermKind::Entity(EntityType::Person)),
    ]);
    for (text, expected) in [
        ("ﾔﾏﾀﾞです", "ﾔﾏﾀﾞ"),
        ("ヤマダです", "ヤマダ"),
        ("ＡＢＣ１２３です", "ＡＢＣ１２３"),
        ("ABC123です", "ABC123"),
        ("ﾊﾞﾝｸです", "ﾊﾞﾝｸ"),
        ("バンクです", "バンク"),
    ] {
        let found = dictionary.scan(text);
        assert_eq!(found.len(), 1, "{text:?}: {found:?}");
        assert_eq!(found[0].text, expected, "{text:?}");
        // The span lands on the bytes the text actually has.
        assert_eq!(&text[found[0].start..found[0].end], expected, "{text:?}");
    }
    // Unrelated text still matches nothing.
    assert!(dictionary.scan("関係ないです").is_empty());
    // A literal and a variant occurrence in one text are both found.
    let found = dictionary.scan("ヤマダとﾔﾏﾀﾞ");
    assert_eq!(
        found.iter().map(|e| e.text.as_str()).collect::<Vec<_>>(),
        vec!["ヤマダ", "ﾔﾏﾀﾞ"],
        "{found:?}"
    );
}

#[test]
fn width_variants_keep_longest_first_and_non_overlap() {
    // The longer term wins its window whole, in any rendering.
    let dictionary = UserDictionary::from_terms([
        ("ヤマダ".to_string(), TermKind::Entity(EntityType::Person)),
        (
            "ヤマダタロウ".to_string(),
            TermKind::Entity(EntityType::Person),
        ),
    ]);
    let found = dictionary.scan("ﾔﾏﾀﾞﾀﾛｳです");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].text, "ﾔﾏﾀﾞﾀﾛｳ");
    assert_eq!((found[0].start, found[0].end), (0, 21));

    // The keep direction finds the same windows in a variant rendering.
    let keep = UserDictionary::from_terms([
        ("ヤマダ".to_string(), TermKind::Keep),
        ("ABC123".to_string(), TermKind::Keep),
    ]);
    assert_eq!(keep.keep_spans("ﾔﾏﾀﾞです"), vec![(0, 12)]);
    assert_eq!(keep.keep_spans("ＡＢＣ１２３です"), vec![(0, 18)]);
    // Both renderings in one text are protected, non-overlapping.
    assert_eq!(keep.keep_spans("ヤマダとﾔﾏﾀﾞ"), vec![(0, 9), (12, 24)]);
}

#[test]
fn a_width_variant_first_mention_is_masked() {
    // The run-4 evasion: a variant-width first mention used to print unmasked
    // with exit 0, because the literal matcher never saw it and the gate had
    // no bound value to look for.
    let dictionary = UserDictionary::from_terms([
        ("ヤマダ".to_string(), TermKind::Entity(EntityType::Person)),
        ("ABC123".to_string(), TermKind::Entity(EntityType::Person)),
    ]);
    let mut session = Session::new(dictionary, false);
    let (masked, detected) = session.masked("ﾔﾏﾀﾞです").unwrap();
    assert_eq!(detected.entities.len(), 1, "{detected:?}");
    assert!(masked.contains('⟦'), "{masked}");
    assert!(!masked.contains("ﾔﾏﾀﾞ"), "{masked}");

    let dictionary =
        UserDictionary::from_terms([("ABC123".to_string(), TermKind::Entity(EntityType::Person))]);
    let mut session = Session::new(dictionary, false);
    let (masked, _) = session.masked("ＡＢＣ１２３です").unwrap();
    assert!(masked.contains('⟦'), "{masked}");
    assert!(!masked.contains("ＡＢＣ１２３"), "{masked}");

    // A term registered in a variant width masks the literal rendering too:
    // the identity is NFKC in both directions.
    let dictionary =
        UserDictionary::from_terms([("ﾔﾏﾀﾞ".to_string(), TermKind::Entity(EntityType::Person))]);
    let mut session = Session::new(dictionary, false);
    let (masked, _) = session.masked("明日はヤマダ様が来ます。").unwrap();
    assert!(!masked.contains("ヤマダ"), "{masked}");
}

#[test]
fn a_keep_registered_in_one_width_protects_the_other() {
    // The keep direction shares the same identity: a keep written in ASCII
    // protects the full-width rendering from another layer's detection.
    let text = "０９０-１２３４-５６７８にかけ直します";

    // Control: without the keep, the phone rule masks the full-width number.
    let mut control = Session::new(UserDictionary::new(), false);
    let (control_masked, control_detected) = control.masked(text).unwrap();
    assert!(
        control_detected
            .entities
            .iter()
            .any(|e| e.kind == EntityType::Phone),
        "the rule layer sees the full-width number: {:?}",
        control_detected.entities
    );
    assert!(!control_masked.contains("０９０"), "{control_masked}");

    // With the ASCII keep registered, the same number stays visible.
    let dictionary = UserDictionary::from_terms([("090-1234-5678".to_string(), TermKind::Keep)]);
    let mut session = Session::new(dictionary, false);
    let (masked, detected) = session.masked(text).unwrap();
    assert!(
        detected
            .entities
            .iter()
            .all(|e| e.kind != EntityType::Phone),
        "the kept window subtracts the rule's detection: {:?}",
        detected.entities
    );
    assert!(
        masked.contains("０９０-１２３４-５６７８"),
        "the kept term stays visible: {masked}"
    );
}
