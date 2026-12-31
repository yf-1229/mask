//! Adversarial round 2 (fail-closed): structured-format encodings, boundary
//! and Unicode-variant edges, capacity overflow, and token-consistency/restore
//! sealing. Complements `tests/adversarial_fail_closed.rs` (round 1) and
//! `tests/leak_regression.rs` — different file, `adversarial2_` test names.
//!
//! Every case uses synthetic data only. Assertion messages carry the case label
//! and counts, never an input value.

mod common;

use std::process::{Command, Stdio};

use mask::detect::dictionary::UserDictionary;
use mask::replace::TOKEN_CLOSE;
use mask::types::EntityType;
use mask::Session;

/// A session with a synthetic one-term dictionary and NER off, so results are
/// deterministic and offline.
fn session() -> Session {
    Session::new(
        UserDictionary::from_terms([("山田太郎".to_string(), EntityType::Person)]),
        false,
    )
}

/// Mask through the conservative entrance and assert none of `forbidden`
/// survives in the masked output.
fn assert_no_leak(label: &str, input: &str, forbidden: &[&str]) {
    let mut session = session();
    let (masked, _result, _suspicions) = session
        .masked_conservatively(input)
        .unwrap_or_else(|_| panic!("case {label}: masking failed"));
    for value in forbidden {
        assert!(
            !masked.contains(value),
            "case {label}: a raw value survived masking"
        );
    }
}

/// Same, plus the masked output must still parse as JSON.
fn assert_no_leak_json(label: &str, input: &str, forbidden: &[&str]) {
    let mut session = session();
    let (masked, _result, _suspicions) = session
        .masked_conservatively(input)
        .unwrap_or_else(|_| panic!("case {label}: masking failed"));
    for value in forbidden {
        assert!(
            !masked.contains(value),
            "case {label}: a raw value survived masking"
        );
    }
    assert!(
        serde_json::from_str::<serde_json::Value>(&masked).is_ok(),
        "case {label}: masked output is not parseable as JSON"
    );
}

// --- A1. URL percent-encoded values -----------------------------------------

#[test]
fn adversarial2_urlenc_email_at_sign() {
    let raw = "taro%40example.com";
    assert_no_leak(
        "urlenc_email_at_sign",
        &format!("連絡先: {raw} です"),
        &[raw, "taro@example.com"],
    );
}

#[test]
fn adversarial2_urlenc_phone_separators_lowercase_hex() {
    let raw = "090%2d1234%2d5678";
    assert_no_leak(
        "urlenc_phone_lowercase",
        &format!("電話: {raw}"),
        &[raw, "09012345678"],
    );
}

#[test]
fn adversarial2_urlenc_email_mixed_at_and_dots() {
    let raw = "taro.yamada%40example%2eco%2ejp";
    assert_no_leak(
        "urlenc_email_mixed",
        &format!("mail {raw}"),
        &[raw, "taro.yamada@example.co.jp"],
    );
}

#[test]
fn adversarial2_urlenc_utf8_percent_name() {
    // UTF-8 percent-encoding of a dictionary name.
    let raw = "%E5%B1%B1%E7%94%B0%E5%A4%AA%E9%83%8E";
    assert_no_leak(
        "urlenc_utf8_name",
        &format!("name={raw}"),
        &[raw, "山田太郎"],
    );
}

// --- A2. XML/HTML character references ----------------------------------------

#[test]
fn adversarial2_entity_numeric_decimal_at() {
    let raw = "taro&#64;example.com";
    assert_no_leak(
        "entity_dec_at",
        &format!("mail {raw}"),
        &[raw, "taro@example.com"],
    );
}

#[test]
fn adversarial2_entity_numeric_hex_at() {
    let raw = "taro&#x40;example.com";
    assert_no_leak(
        "entity_hex_at",
        &format!("mail {raw}"),
        &[raw, "taro@example.com"],
    );
}

#[test]
fn adversarial2_entity_named_reference() {
    let raw = "taro&commat;example.com";
    assert_no_leak(
        "entity_named_commat",
        &format!("mail {raw}"),
        &[raw, "taro@example.com"],
    );
}

#[test]
fn adversarial2_entity_numeric_name_with_honorific() {
    let raw = "&#x5c71;&#x7530;&#x592a;&#x90ce;";
    assert_no_leak("entity_hex_name", &format!("{raw}様"), &[raw, "山田太郎"]);
}

// --- A3. CSV quoted fields ----------------------------------------------------

#[test]
fn adversarial2_csv_quoted_field_with_comma() {
    let raw = "090-1234-5678";
    assert_no_leak(
        "csv_quoted_comma",
        &format!("name,note\n\"山田, {raw}\""),
        &[raw],
    );
}

#[test]
fn adversarial2_csv_doublequote_escaped_separator_in_number() {
    // A CSV writer escapes a quote inside a quoted field by doubling it; used
    // as a digit separator the raw rules cannot see the card number.
    let raw = "\"4242\"\"4242\"\"4242\"\"4242\"";
    assert_no_leak(
        "csv_dquote_separator_card",
        &format!("card\n{raw}"),
        &[raw, "4242424242424242"],
    );
}

#[test]
fn adversarial2_csv_quoted_newline_inside_value() {
    let raw = "090-1234\n-5678";
    assert_no_leak(
        "csv_quoted_newline",
        &format!("tel\n\"{raw}\""),
        &[raw, "09012345678"],
    );
}

// --- A4. logfmt / ini / SQL key="value" ---------------------------------------

#[test]
fn adversarial2_logfmt_quoted_value() {
    let raw = "090-1234-5678";
    assert_no_leak(
        "logfmt_quoted",
        &format!("level=info phone=\"{raw}\""),
        &[raw],
    );
}

#[test]
fn adversarial2_sql_insert_quoted_value() {
    let raw = "taro@example.com";
    assert_no_leak(
        "sql_insert",
        &format!("INSERT INTO users VALUES ('{raw}');"),
        &[raw],
    );
}

// --- A5. JSON \uXXXX-escaped digit runs -----------------------------------------

#[test]
fn adversarial2_json_escaped_phone_digits() {
    let raw = r"\u0030\u0039\u0030\u002d\u0031\u0032\u0033\u0034\u002d\u0035\u0036\u0037\u0038";
    let input = format!(r#"{{"tel": "{raw}"}}"#);
    assert_no_leak_json(
        "json_escaped_phone",
        &input,
        &[raw, "090-1234-5678", "09012345678"],
    );
}

#[test]
fn adversarial2_json_escaped_card_digits() {
    let raw = r"\u0034\u0032\u0034\u0032\u0034\u0032\u0034\u0032\u0034\u0032\u0034\u0032\u0034\u0032\u0034\u0032\u0034\u0032";
    let input = format!(r#"{{"card": "{raw}"}}"#);
    assert_no_leak_json("json_escaped_card", &input, &[raw, "4242424242424242"]);
}

// --- A6. secret on the JSON key side -------------------------------------------

#[test]
fn adversarial2_json_secret_in_key() {
    let raw = "taro@example.com";
    assert_no_leak("json_key_email", &format!(r#"{{"{raw}": "mail"}}"#), &[raw]);
}

#[test]
fn adversarial2_json_escaped_secret_key() {
    let raw = r"\u0074\u0061\u0072\u006f@example.com";
    let input = format!(r#"{{"{raw}": "mail"}}"#);
    assert_no_leak_json("json_escaped_key_email", &input, &[raw, "taro@example.com"]);
}

// --- A8. address variants ------------------------------------------------------

#[test]
fn adversarial2_address_chome_ban() {
    let raw = "〒100-0001 東京都千代田区千代田1丁目1番";
    assert_no_leak("address_chome_ban", &format!("住所: {raw}"), &[raw]);
}

#[test]
fn adversarial2_address_fullwidth_postal() {
    let raw = "〒１００－０００１　東京都千代田区千代田１－１";
    assert_no_leak(
        "address_fullwidth_postal",
        &format!("住所: {raw}"),
        &[raw, "〒100-0001 東京都千代田区千代田1-1"],
    );
}

// --- A9. email local-part forms --------------------------------------------------

#[test]
fn adversarial2_email_quoted_local_with_space() {
    let raw = "\"taro yamada\"@example.com";
    assert_no_leak(
        "email_quoted_local_space",
        &format!("mail {raw}"),
        &[raw, "yamada\"@example.com"],
    );
}

#[test]
fn adversarial2_email_consecutive_dots_unquoted() {
    let raw = "taro..yamada@example.com";
    assert_no_leak("email_consecutive_dots", &format!("mail {raw}"), &[raw]);
}

// --- B10. format characters missing from the drop list ---------------------------

#[test]
fn adversarial2_format_variation_selector_in_phone() {
    let raw = "090\u{FE0F}-1234-5678";
    assert_no_leak(
        "format_vs16_phone",
        &format!("電話 {raw}"),
        &[raw, "09012345678"],
    );
}

#[test]
fn adversarial2_format_c0_control_in_email() {
    let raw = "us\u{0001}er@example.com";
    // The fragment matters as much as the whole: a partial mask that leaves
    // the local-part prefix behind is still a leak of value material.
    assert_no_leak(
        "format_c0_email",
        &format!("mail {raw}"),
        &[raw, "user@example.com", "us\u{0001}"],
    );
}

#[test]
fn adversarial2_format_nbsp_in_phone() {
    // NFKC folds NBSP to a plain space, which the separator collapse joins.
    let raw = "090\u{00A0}-1234-5678";
    assert_no_leak(
        "format_nbsp_phone",
        &format!("電話 {raw}"),
        &[raw, "09012345678"],
    );
}

// --- B11. right-guard digit extension ---------------------------------------------

#[test]
fn adversarial2_right_guard_phone_one_extra_digit() {
    let raw = "090-1234-56789";
    assert_no_leak(
        "right_guard_phone_extra_digit",
        &format!("電話 {raw}"),
        &[raw],
    );
}

#[test]
fn adversarial2_right_guard_card_one_extra_digit() {
    let raw = "42424242424242424";
    assert_no_leak(
        "right_guard_card_extra_digit",
        &format!("card {raw}"),
        &[raw],
    );
}

// --- B12. offset boundaries -------------------------------------------------------

#[test]
fn adversarial2_boundary_astral_chars_around_value() {
    let raw = "090-1234-5678";
    assert_no_leak(
        "boundary_astral_around",
        &format!("\u{1F600}{raw}\u{1F601}"),
        &[raw],
    );
}

#[test]
fn adversarial2_boundary_value_at_text_start_and_end() {
    let phone = "090-1234-5678";
    let mail = "taro@example.com";
    assert_no_leak(
        "boundary_start_and_end",
        &format!("{phone}の件、連絡は{mail}まで"),
        &[phone, mail],
    );
}

// --- B13. entity-capacity overflow fails closed -------------------------------------

#[test]
fn adversarial2_capacity_overflow_returns_error_not_partial_output() {
    let mut small = Session::with_capacity(UserDictionary::new(), false, 1);
    // Two distinct values, one id: the run must fail, not emit a half-masked
    // string with one value still in clear.
    let outcome = small.masked_conservatively("電話 090-1234-5678 と 080-9876-5432 です");
    assert!(
        outcome.is_err(),
        "capacity overflow must fail closed, not return partial output"
    );
}

/// CLI: with `session.capacity = 1` and two distinct values in one file, the
/// quick mask must exit non-zero and write no `_masked` file.
#[test]
fn adversarial2_capacity_overflow_cli_writes_nothing() {
    let dir = common::temp_dir("adv2-capacity");
    let dictionary = common::dict_file::<&str, &str>(&[]);
    let config = common::temp_file(
        "adv2-capacity.toml",
        &format!(
            "[mask]\nuse_ner = false\ndictionary = {:?}\n\n[session]\ncapacity = 1\n",
            dictionary.display().to_string()
        ),
    );
    let src = dir.join("notes.md");
    std::fs::write(&src, "電話 090-1234-5678 と 080-9876-5432 です\n").expect("write input");
    let output = binary()
        .current_dir(&dir)
        .args([
            "--no-color",
            "--config",
            config.to_str().expect("path"),
            src.to_str().expect("path"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("cannot run mask");
    assert!(
        !output.status.success(),
        "capacity overflow must exit non-zero"
    );
    assert!(
        !dir.join("notes_masked.md").exists(),
        "no masked file may be written on a failed run"
    );
}

// --- B14. quoted field split internally by a newline -------------------------------

#[test]
fn adversarial2_quoted_field_newline_and_comma_combined() {
    let raw = "090-1234\n-5678";
    assert_no_leak(
        "quoted_newline_comma",
        &format!("a,b\n\"x,y\n{raw}\""),
        &[raw, "09012345678"],
    );
}

// --- E22. fake tokens mixed into the input -------------------------------------------

#[test]
fn adversarial2_fake_token_does_not_survive_masking() {
    let fake = format!("⟦電話1{TOKEN_CLOSE}");
    let phone = "090-1234-5678";
    let input = format!("前回の{fake}と実際の電話 {phone} です");
    let mut session = session();
    let (masked, _result) = session.masked(&input).expect("masking must not fail");
    assert!(
        !masked.contains(&fake),
        "a token-shaped string from the input survived masking verbatim"
    );
    assert!(!masked.contains(phone), "the real value survived masking");
    // Restore must not turn the fake token into the real value: the restored
    // text carries the real value exactly once (its own occurrence).
    let restored = session.unmasked(&masked);
    assert_eq!(
        restored.text.matches(phone).count(),
        1,
        "the fake token must not restore to the raw value"
    );
}

// --- E23. a lone fake token restores verbatim with a warning -------------------------

#[test]
fn adversarial2_fake_token_alone_restores_verbatim_with_warning() {
    let mut session = session();
    let (masked, _result) = session
        .masked("担当は山田太郎です")
        .expect("masking must not fail");
    let restored = session.unmasked(&format!("{masked} 結果は⟦口座42{TOKEN_CLOSE}でした"));
    assert_eq!(restored.restored, 1, "only the real token restores");
    assert!(
        restored.unresolved_tokens.len() == 1 || !restored.warnings.is_empty(),
        "a lone fake token must be reported, not silently dropped"
    );
    assert!(
        restored.text.contains("⟦口座42"),
        "the fake token stays verbatim in the restored text"
    );
    assert!(
        !restored.text.contains("山田太郎様"),
        "no raw value may appear beyond the restored token"
    );
}

// --- E24. label-mutated token must not rebind to another kind ---------------------------

#[test]
fn adversarial2_label_mutated_token_is_not_rebound() {
    let mut session = session();
    let (masked, _result) = session
        .masked("担当は山田太郎です")
        .expect("masking must not fail");
    let rec = session
        .pseudonyms
        .records()
        .into_iter()
        .find(|r| r.kind == EntityType::Person)
        .expect("a person binding exists");
    let digits = rec
        .token
        .trim_start_matches('⟦')
        .trim_end_matches(TOKEN_CLOSE)
        .trim_start_matches("人名");
    // Same id, different label: must not restore to the person.
    let mutated = format!("⟦組織{digits}{TOKEN_CLOSE}");
    let restored = session.unmasked(&mutated);
    assert!(
        !restored.text.contains("山田太郎"),
        "a label-mutated token restored to a raw value of another kind"
    );
    assert!(
        restored.text.contains(&mutated),
        "the mutated token stays verbatim"
    );
    assert!(
        !restored.warnings.is_empty() || !restored.unresolved_tokens.is_empty(),
        "the mutated token is reported"
    );
    assert!(
        masked.contains('⟦'),
        "sanity: the real mask produced a token"
    );
}

// --- E25. output gate fires on the file path -------------------------------------------

/// CLI: a value that survives inside a `keep` window while its other occurrence
/// is bound must refuse the file write — the gate on the `FILE_masked` path,
/// not just on stdout.
#[test]
fn adversarial2_output_gate_fires_on_file_write() {
    let dir = common::temp_dir("adv2-file-gate");
    let dictionary = common::dict_file(&[("090-1234-5678 (代表)", "keep")]);
    let config = common::config_file("adv2-gate.toml", &dictionary, "");
    let src = dir.join("notes.md");
    std::fs::write(&src, "代表: 090-1234-5678 (代表)\n直通: 090-1234-5678\n").expect("write input");
    let output = binary()
        .current_dir(&dir)
        .args([
            "--no-color",
            "--config",
            config.to_str().expect("path"),
            src.to_str().expect("path"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("cannot run mask");
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert_eq!(output.status.code(), Some(1), "the gate must fail closed");
    assert!(stderr.contains("[output gate]"), "{stderr}");
    assert!(
        !dir.join("notes_masked.md").exists(),
        "no masked file may be written when the gate fires"
    );
    // The report never repeats the value it is reporting.
    assert!(!stderr.contains("090"), "{stderr}");
}

// --- CLI helper -----------------------------------------------------------------------

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mask"));
    command.env("MASK_CONFIG", isolated_config());
    command
}

fn isolated_config() -> &'static std::path::Path {
    static CONFIG: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| common::temp_file("isolated-adv2.toml", ""))
        .as_path()
}

// ============================================================================
// Round 2 phase B — category C (vault/config/dictionary fail-closed) and
// category D (judge/update limits). Synthetic data only; assertion messages
// carry the case label and counts, never an input value.
// ============================================================================

use std::io::{Read, Write};
use std::net::TcpListener;

use mask::cli;
use mask::config::Config;
use mask::judge::http::HttpJudge;
use mask::judge::{Candidate, Claim, Judge, Verdict};
use mask::vault::Vault;

// --- C15. invalid UTF-8 in input file / dictionary file -------------------

/// CLI: a file argument that is not valid UTF-8 must fail the run, and no
/// `_masked` file may appear (round-1 #50 pinned stdin; the file path is the
/// same `read_to_string` contract and is pinned here too).
#[test]
fn adversarial2_c15_input_file_invalid_utf8_fails_closed() {
    let dir = common::temp_dir("adv2-c15-input");
    let dictionary = common::dict_file::<&str, &str>(&[]);
    let config = common::temp_file(
        "adv2-c15-input.toml",
        &format!(
            "[mask]\nuse_ner = false\ndictionary = {:?}\n",
            dictionary.display().to_string()
        ),
    );
    let src = dir.join("notes.md");
    std::fs::write(&src, b"plain text \xFF\xFE more text\n").expect("write input");
    let output = binary()
        .current_dir(&dir)
        .args([
            "--no-color",
            "--config",
            config.to_str().expect("path"),
            src.to_str().expect("path"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("cannot run mask");
    assert!(
        !output.status.success(),
        "an invalid-UTF-8 input file must fail the run"
    );
    assert!(
        !dir.join("notes_masked.md").exists(),
        "no masked file may be written from an unreadable input"
    );
}

/// CLI: a dictionary the config names that is not valid UTF-8 must fail the
/// run (running with an empty dictionary instead would mask less).
#[test]
fn adversarial2_c15_dictionary_invalid_utf8_fails_closed() {
    let dir = common::temp_dir("adv2-c15-dict");
    let bad_dict = dir.join("dict.tsv");
    std::fs::write(&bad_dict, b"term\t\xFF\xFE\n").expect("write dictionary");
    let config = common::temp_file(
        "adv2-c15-dict.toml",
        &format!(
            "[mask]\nuse_ner = false\ndictionary = {:?}\n",
            bad_dict.display().to_string()
        ),
    );
    let src = dir.join("notes.md");
    std::fs::write(&src, "電話 090-1234-5678 です\n").expect("write input");
    let output = binary()
        .current_dir(&dir)
        .args([
            "--no-color",
            "--config",
            config.to_str().expect("path"),
            src.to_str().expect("path"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("cannot run mask");
    assert!(
        !output.status.success(),
        "an invalid-UTF-8 dictionary must fail the run, not be skipped"
    );
    assert!(
        !dir.join("notes_masked.md").exists(),
        "no masked file may be written when the dictionary cannot load"
    );
}

/// Library: `UserDictionary::load` on a non-UTF-8 file is an error, not an
/// empty dictionary.
#[test]
fn adversarial2_c15_dictionary_load_invalid_utf8_is_error() {
    let dir = common::temp_dir("adv2-c15-lib");
    let path = dir.join("dict.tsv");
    std::fs::write(&path, [0x61u8, 0x09, 0xFF, 0x0A]).expect("write bytes");
    assert!(
        UserDictionary::load(&path).is_err(),
        "invalid UTF-8 in a dictionary file must be an error"
    );
}

// --- C16. restore --out collision ----------------------------------------------

/// `restore -o` must refuse to write onto the input file itself.
#[test]
fn adversarial2_c16_restore_out_same_as_input_refused() {
    let dir = common::temp_dir("adv2-c16-same");
    let src = dir.join("masked.md");
    std::fs::write(&src, "x\n").expect("write input");
    assert!(
        cli::restore_out_conflict(Some(&src), &src).is_err(),
        "out == input must be refused"
    );
    // A sibling name is fine (control).
    assert!(cli::restore_out_conflict(Some(&src), &dir.join("restored.md")).is_ok());
}

/// `restore -o` must refuse to overwrite an existing file, whichever input
/// (file or stdin) the restored text came from.
#[test]
fn adversarial2_c16_restore_out_existing_file_refused() {
    let dir = common::temp_dir("adv2-c16-exists");
    let src = dir.join("masked.md");
    let out = dir.join("out.md");
    std::fs::write(&src, "x\n").expect("write input");
    std::fs::write(&out, "previous contents\n").expect("write existing out");
    assert!(
        cli::restore_out_conflict(Some(&src), &out).is_err(),
        "an existing --out file must be refused"
    );
    assert!(
        cli::restore_out_conflict(None, &out).is_err(),
        "an existing --out file must be refused even for stdin input"
    );
    // A fresh name is fine (control).
    assert!(cli::restore_out_conflict(None, &dir.join("fresh.md")).is_ok());
}

/// CLI: `restore --out <same as input>` must fail before the vault is even
/// located — no vault exists here, so the conflict error (not "no vault")
/// proves the guard fires ahead of the vault check, the lock, and the
/// passphrase prompt. Synthetic paths only; no vault, no passphrase, no PTY.
#[test]
fn adversarial2_c16_cli_out_same_as_input_fails_before_vault_touch() {
    let dir = common::temp_dir("adv2-c16-cli-same");
    let src = dir.join("masked.md");
    std::fs::write(&src, "synthetic masked text\n").expect("write input");
    let missing_vault = dir.join("no-such-vault");
    let output = binary()
        .current_dir(&dir)
        .args([
            "--no-color",
            "restore",
            "--vault-path",
            missing_vault.to_str().expect("path"),
            "-o",
            src.to_str().expect("path"),
            src.to_str().expect("path"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("cannot run mask");
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("--out"), "{stderr}");
    assert!(stderr.contains("input file"), "{stderr}");
    assert!(
        !stderr.contains("no vault"),
        "the conflict guard must fire before the vault is located: {stderr}"
    );
    assert!(
        !stderr.contains("passphrase"),
        "the run must end before the passphrase prompt: {stderr}"
    );
    // The input is untouched.
    assert_eq!(
        std::fs::read_to_string(&src).expect("read input"),
        "synthetic masked text\n"
    );
}

/// CLI: `restore --out <existing file>` must fail with the conflict error
/// before the passphrase prompt (vault absent here), whichever input route —
/// file or stdin — the run would have used. The existing file is untouched.
#[test]
fn adversarial2_c16_cli_out_existing_file_fails_before_passphrase() {
    let dir = common::temp_dir("adv2-c16-cli-exists");
    let src = dir.join("masked.md");
    let out = dir.join("out.md");
    std::fs::write(&src, "synthetic masked text\n").expect("write input");
    std::fs::write(&out, "previous synthetic contents\n").expect("write existing out");
    let missing_vault = dir.join("no-such-vault");

    // File input route.
    let output = binary()
        .current_dir(&dir)
        .args([
            "--no-color",
            "restore",
            "--vault-path",
            missing_vault.to_str().expect("path"),
            "-o",
            out.to_str().expect("path"),
            src.to_str().expect("path"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("cannot run mask");
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("already exists"), "{stderr}");
    assert!(
        !stderr.contains("no vault") && !stderr.contains("passphrase"),
        "the run must end before the vault check and the passphrase prompt: {stderr}"
    );

    // Stdin input route: the guard takes no input path and still refuses.
    let output = binary()
        .current_dir(&dir)
        .args([
            "--no-color",
            "restore",
            "--vault-path",
            missing_vault.to_str().expect("path"),
            "-o",
            out.to_str().expect("path"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(b"synthetic masked text\n")?;
            child.wait_with_output()
        })
        .expect("cannot run mask");
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("already exists"), "{stderr}");

    // The pre-existing destination keeps its contents.
    assert_eq!(
        std::fs::read_to_string(&out).expect("read out"),
        "previous synthetic contents\n"
    );
}

// --- C17. config boundary values ----------------------------------------------

/// File route: `session.capacity = 0` is refused, 1 and absent are accepted.
#[test]
fn adversarial2_c17_file_capacity_boundaries() {
    assert!(Config::from_toml("[session]\ncapacity = 0\n").is_err());
    assert!(Config::from_toml("[session]\ncapacity = 1\n").is_ok());
    assert!(Config::from_toml("").is_ok());
}

// --- C18. restore --original traversal-shaped names ---------------------------

/// The vault resolves `--original` by exact index match, so traversal-shaped
/// names must resolve to nothing. Library level: the CLI path needs a terminal
/// passphrase, so the guard itself is exercised through `Vault::open_original`.
#[test]
fn adversarial2_c18_original_traversal_names_are_refused() {
    let dir = common::temp_dir("adv2-c18");
    let vault = Vault::at(dir.join("vault"));
    let pass = "correct horse battery staple";
    vault.create(Some(pass)).expect("create vault");
    let src = dir.join("orig");
    std::fs::create_dir_all(src.join("sub")).expect("mkdir");
    std::fs::write(src.join("list.txt"), b"first-bytes").expect("write");
    std::fs::write(src.join("sub").join("data.bin"), b"second-bytes").expect("write");
    let imported = vault.import_originals(Some(pass), &src).expect("import");
    assert_eq!(imported.len(), 2);
    // Controls: the recorded names open.
    assert!(vault.open_original(Some(pass), "list.txt").is_ok());
    assert!(vault.open_original(Some(pass), "sub/data.bin").is_ok());
    // Traversal-shaped and absolute names resolve to nothing.
    for hostile in [
        "..",
        "../vault/table.maskbox",
        "../../etc/passwd",
        "/etc/passwd",
        "sub/../../list.txt",
        "sub/../table.maskbox",
        "list.txt/../list.txt",
        "sub\\..\\data.bin",
        "./list.txt",
    ] {
        assert!(
            vault.open_original(Some(pass), hostile).is_err(),
            "traversal-shaped name must not resolve: {hostile:?}"
        );
    }
}

// --- D19. loopback HTTP judge: every failure mode lands on Ambiguous -----------

/// Serve one canned HTTP response on a loopback port; returns the base URL.
fn serve_once(status: &str, content_type: &str, body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    let head = format!(
        "HTTP/1.1 {status}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&body);
        let _ = stream.flush();
    });
    format!("http://127.0.0.1:{port}")
}

/// A loopback port that accepts one connection and answers only after a delay
/// far beyond the judge's own deadline.
fn serve_late() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut chunk = [0u8; 4096];
            let _ = stream.read(&mut chunk);
            std::thread::sleep(std::time::Duration::from_secs(5));
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\n{}");
        }
    });
    format!("http://127.0.0.1:{port}")
}

fn judge_verdict(base: &str, timeout_seconds: f64) -> Verdict {
    let judge = HttpJudge::new(format!("{base}/v1"), None, timeout_seconds);
    judge.verdict(&Candidate {
        text: "山田太郎",
        kind: EntityType::Person,
        claim: Claim::LexiconName,
        context: "",
    })
}

#[test]
fn adversarial2_d19_judge_http_500_is_ambiguous() {
    let base = serve_once("500 Internal Server Error", "text/plain", b"boom".to_vec());
    assert_eq!(judge_verdict(&base, 2.0), Verdict::Ambiguous);
}

#[test]
fn adversarial2_d19_judge_http_invalid_json_is_ambiguous() {
    let base = serve_once("200 OK", "application/json", b"{ not json".to_vec());
    assert_eq!(judge_verdict(&base, 2.0), Verdict::Ambiguous);
}

#[test]
fn adversarial2_d19_judge_http_empty_body_is_ambiguous() {
    let base = serve_once("200 OK", "application/json", Vec::new());
    assert_eq!(judge_verdict(&base, 2.0), Verdict::Ambiguous);
}

#[test]
fn adversarial2_d19_judge_http_missing_choices_is_ambiguous() {
    let base = serve_once("200 OK", "application/json", br#"{"choices": []}"#.to_vec());
    assert_eq!(judge_verdict(&base, 2.0), Verdict::Ambiguous);
}

#[test]
fn adversarial2_d19_judge_http_huge_body_is_ambiguous() {
    // Multi-megabyte garbage: must come back ambiguous without the run hanging
    // or growing without bound.
    let base = serve_once("200 OK", "application/json", vec![b'x'; 2 * 1024 * 1024]);
    assert_eq!(judge_verdict(&base, 5.0), Verdict::Ambiguous);
}

#[test]
fn adversarial2_d19_judge_http_timeout_is_ambiguous() {
    let base = serve_late();
    let started = std::time::Instant::now();
    // A short judge deadline is configurable, so the case stays fast: the
    // judge's own clock (well under a second here) must fire before the
    // server's 5 s delay.
    let verdict = judge_verdict(&base, 0.3);
    let elapsed = started.elapsed();
    assert_eq!(verdict, Verdict::Ambiguous);
    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "the judge deadline, not the server delay, must end the wait"
    );
}

/// Control: a well-formed loopback answer still reads, so the ambiguous
/// results above are failure-mode pins, not a broken harness.
#[test]
fn adversarial2_d19_judge_http_control_confirm() {
    let body = br#"{"choices":[{"message":{"content":"confirm"}}]}"#.to_vec();
    let base = serve_once("200 OK", "application/json", body);
    assert_eq!(judge_verdict(&base, 2.0), Verdict::Confirm);
}

// --- D20. update feed: broken / huge answers fail closed -----------------------

#[test]
fn adversarial2_d20_update_parse_broken_json_refused() {
    assert!(cli::parse_latest_version("{ not json").is_err());
    assert!(cli::parse_latest_version("").is_err());
}

#[test]
fn adversarial2_d20_update_parse_missing_or_typed_version_refused() {
    assert!(cli::parse_latest_version("{}").is_err());
    assert!(cli::parse_latest_version(r#"{"crate":{"max_version":123}}"#).is_err());
    assert!(cli::parse_latest_version(r#"{"crate":{"max_version":null}}"#).is_err());
}

#[test]
fn adversarial2_d20_update_parse_garbage_version_string_refused() {
    // A feed answer that is not version-shaped must be an error (which the
    // caller treats as "unknown", i.e. look closer), not a silent "up to date".
    assert!(cli::parse_latest_version(r#"{"crate":{"max_version":"latest"}}"#).is_err());
    assert!(cli::parse_latest_version(r#"{"crate":{"max_version":"2.0.0\nrm -rf"}}"#).is_err());
}

#[test]
fn adversarial2_d20_update_parse_valid_answers_accepted() {
    assert_eq!(
        cli::parse_latest_version(r#"{"crate":{"max_version":"2.1.0"}}"#).expect("parses"),
        "2.1.0"
    );
    // The 1.x-era fallback key still works.
    assert_eq!(
        cli::parse_latest_version(r#"{"crate":{"newest_version":"1.9.3"}}"#).expect("parses"),
        "1.9.3"
    );
}

#[tokio::test]
async fn adversarial2_d20_update_fetch_oversize_body_refused() {
    let base = serve_once("200 OK", "application/json", vec![b'x'; 2 * 1024 * 1024]);
    assert!(
        cli::fetch_latest_version_from(&base, 5.0).await.is_err(),
        "an oversize update-feed response must be refused"
    );
}

#[tokio::test]
async fn adversarial2_d20_update_fetch_invalid_json_refused() {
    let base = serve_once("200 OK", "application/json", b"<html>502</html>".to_vec());
    assert!(cli::fetch_latest_version_from(&base, 5.0).await.is_err());
}

#[tokio::test]
async fn adversarial2_d20_update_fetch_http_500_refused() {
    let base = serve_once("500 Internal Server Error", "text/plain", b"boom".to_vec());
    assert!(cli::fetch_latest_version_from(&base, 5.0).await.is_err());
}

#[tokio::test]
async fn adversarial2_d20_update_fetch_valid_answer_accepted() {
    let body = br#"{"crate":{"max_version":"9.9.9"}}"#.to_vec();
    let base = serve_once("200 OK", "application/json", body);
    assert_eq!(
        cli::fetch_latest_version_from(&base, 5.0)
            .await
            .expect("parses"),
        "9.9.9"
    );
}

// --- D21. update version comparison boundaries ----------------------------------

#[test]
fn adversarial2_d21_version_compare_digit_padding() {
    assert!(cli::is_behind("1.9.3", "1.10.0"), "10 must outrank 9");
    assert!(!cli::is_behind("1.10.0", "1.9.3"));
    assert!(!cli::is_behind("2.0.0", "2.0.0"));
    assert!(cli::is_behind("2.0.0", "v2.0.1"));
    assert!(!cli::is_behind("v2.0.1", "2.0.1"));
    assert!(cli::is_behind("2.0.0", "2.0.0.1"));
}

#[test]
fn adversarial2_d21_version_compare_overflow_fails_closed() {
    // A latest version with more digits than the numeric parse holds must read
    // as *newer*, never wrap to zero and report "up to date".
    let huge = "9".repeat(40);
    assert!(
        cli::is_behind("2.0.0", &huge),
        "an overflowing latest version must fail closed to 'behind'"
    );
}
