//! Adversarial and fail-closed tests: boundary inputs, structured formats,
//! Unicode-adjacent forms, multi-entity interaction, and CLI failure modes.
//!
//! Every case here uses synthetic dummy data in a temporary directory. No
//! assertion message embeds an input value; tests judge on counts, booleans,
//! and token structure only. Cases where the current behavior is a known miss
//! are deliberately excluded (tracked out of band) — this file pins only what
//! already holds: masking happens, fail-closed paths exit non-zero without
//! emitting plaintext, and no detected value survives into masked output.

mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use mask::detect::dictionary::UserDictionary;
use mask::detect::rules::run_rule_detection;
use mask::replace::PseudonymMap;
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

/// All `⟦…⟧` tokens in a text, in order of appearance.
fn tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find('⟦') {
        let after_open = &rest[open + '⟦'.len_utf8()..];
        match after_open.find('⟧') {
            Some(close) => {
                out.push(format!("⟦{}⟧", &after_open[..close]));
                rest = &after_open[close + '⟧'.len_utf8()..];
            }
            None => break,
        }
    }
    out
}

/// Mask once and assert no detected raw value survives in the masked output.
fn mask_and_assert_no_raw_leak(s: &mut Session, input: &str) -> (String, usize) {
    let (masked, result) = s.masked(input).expect("masking must not fail");
    for entity in &result.entities {
        assert!(
            !masked.contains(&entity.text),
            "a detected value survived masking ({} entities found)",
            result.entities.len()
        );
    }
    (masked, result.entities.len())
}

// --- boundary and malformed input --------------------------------------------

#[test]
fn boundary_empty_string_masks_to_empty() {
    let mut s = session();
    let (masked, n) = mask_and_assert_no_raw_leak(&mut s, "");
    assert_eq!(masked, "");
    assert_eq!(n, 0);
}

#[test]
fn boundary_whitespace_only_is_untouched_and_safe() {
    let mut s = session();
    let input = "   \t  \r\n  ";
    let (masked, n) = mask_and_assert_no_raw_leak(&mut s, input);
    assert_eq!(masked, input);
    assert_eq!(n, 0);
}

#[test]
fn boundary_crlf_around_value_still_masks() {
    let mut s = session();
    let (masked, n) = mask_and_assert_no_raw_leak(&mut s, "line1\r\n090-1234-5678\r\nline3");
    assert_eq!(n, 1);
    assert!(tokens(&masked).len() == 1);
}

#[test]
fn boundary_bom_prefix_does_not_hide_value() {
    let mut s = session();
    let (_, n) = mask_and_assert_no_raw_leak(&mut s, "\u{feff}090-1234-5678");
    assert_eq!(n, 1);
}

#[test]
fn boundary_nul_and_control_chars_around_value_still_mask() {
    let mut s = session();
    let (_, n) = mask_and_assert_no_raw_leak(&mut s, "a\u{0}\u{7}090-1234-5678\u{0}b");
    assert_eq!(n, 1);
}

#[test]
fn boundary_value_at_eof_without_newline_masks() {
    let mut s = session();
    let (_, n) = mask_and_assert_no_raw_leak(&mut s, "090-1234-5678");
    assert_eq!(n, 1);
}

#[test]
fn boundary_very_long_line_still_masks_value_at_the_end() {
    let mut s = session();
    let input = format!("{}090-1234-5678", "あ".repeat(50_000));
    let (_, n) = mask_and_assert_no_raw_leak(&mut s, &input);
    assert_eq!(n, 1);
}

// --- structured formats --------------------------------------------------------

#[test]
fn structure_json_duplicate_keys_both_mask_with_one_token() {
    let mut s = session();
    let input = r#"{"a":"090-1234-5678","b":"090-1234-5678"}"#;
    let (masked, n) = mask_and_assert_no_raw_leak(&mut s, input);
    assert_eq!(n, 2, "both duplicate-key values must be detected");
    let toks = tokens(&masked);
    assert_eq!(toks.len(), 2);
    assert_eq!(toks[0], toks[1], "same value must keep one token");
}

#[test]
fn structure_json_deeply_nested_values_mask() {
    let mut s = session();
    let input = r#"{"x":{"arr":["090-1234-5678",{"y":"03-1234-5678"}]}}"#;
    let (_, n) = mask_and_assert_no_raw_leak(&mut s, input);
    assert_eq!(n, 2);
}

#[test]
fn structure_json_escaped_quotes_around_value_still_mask() {
    let mut s = session();
    let input = r#"{"n":"mail \"a@b.co.jp\" end"}"#;
    let (_, n) = mask_and_assert_no_raw_leak(&mut s, input);
    assert_eq!(n, 1);
}

#[test]
fn structure_csv_quoted_fields_mask() {
    let mut s = session();
    let input = "\"090-1234-5678\",\"a@b.co.jp\",plain";
    let (_, n) = mask_and_assert_no_raw_leak(&mut s, input);
    assert_eq!(n, 2);
}

#[test]
fn structure_yaml_quoted_value_with_comment_masks() {
    let mut s = session();
    let input = "phone: \"090-1234-5678\" # comment";
    let (_, n) = mask_and_assert_no_raw_leak(&mut s, input);
    assert_eq!(n, 1);
}

#[test]
fn structure_toml_single_quoted_value_masks() {
    let mut s = session();
    let input = "phone = '090-1234-5678'";
    let (_, n) = mask_and_assert_no_raw_leak(&mut s, input);
    assert_eq!(n, 1);
}

#[test]
fn structure_url_userinfo_and_query_params_mask() {
    let mut s = session();
    let input = "see https://user:s3cr3t@example.com/p?q=090-1234-5678&x=a@b.co.jp#frag now";
    let (masked, n) = mask_and_assert_no_raw_leak(&mut s, input);
    assert_eq!(n, 3, "userinfo email, query phone, query email");
    assert!(
        !masked.contains("s3cr3t"),
        "the userinfo password must not survive in plaintext"
    );
    assert!(
        !masked.contains("user:s3cr3t"),
        "the raw userinfo credential must not survive in plaintext"
    );
}

#[test]
fn structure_email_plus_addressing_and_subdomain_mask() {
    let mut s = session();
    let (_, n1) = mask_and_assert_no_raw_leak(&mut s, "taro.yamada+dev@example.co.jp まで");
    let (_, n2) = mask_and_assert_no_raw_leak(&mut s, "user@mail.example.co.jp まで");
    assert_eq!(n1, 1);
    assert_eq!(n2, 1);
}

// --- Unicode-adjacent forms that must still mask (safety confirmed) -----------

/// Separator variants inside a phone number that detection accepts.
#[test]
fn unicode_phone_separator_variants_all_mask() {
    let variants = [
        "090 1234 5678",
        "090\u{3000}1234\u{3000}5678",
        "090\u{2010}1234\u{2010}5678",
        "090\u{30fc}1234\u{30fc}5678",
        "090\u{2013}1234\u{2013}5678",
        "090\u{2212}1234\u{2212}5678",
        "090-1234 5678",
    ];
    for v in variants {
        let mut s = session();
        let input = format!("電話は {v} です");
        let (_, n) = mask_and_assert_no_raw_leak(&mut s, &input);
        assert_eq!(n, 1, "separator variant must still be detected ({n} found)");
    }
}

#[test]
fn unicode_surrounding_brackets_and_rtl_marks_still_mask() {
    for input in [
        "(090-1234-5678)",
        "「090-1234-5678」",
        "\u{202e}090-1234-5678\u{202c}",
    ] {
        let mut s = session();
        let (_, n) = mask_and_assert_no_raw_leak(&mut s, &format!("tel {input} end"));
        assert_eq!(n, 1, "phone next to marks must be detected ({n} found)");
    }
}

#[test]
fn unicode_halfwidth_kana_neighbors_do_not_hide_value() {
    let mut s = session();
    let (_, n) = mask_and_assert_no_raw_leak(&mut s, "ｱｲｳ 090-1234-5678 ｴｵ");
    assert_eq!(n, 1);
}

#[test]
fn unicode_fullwidth_digits_mask_and_share_token_with_halfwidth() {
    let mut s = session();
    let (masked, n) =
        mask_and_assert_no_raw_leak(&mut s, "090-1234-5678 と ０９０－１２３４－５６７８");
    assert_eq!(n, 2);
    let toks = tokens(&masked);
    assert_eq!(toks.len(), 2);
    assert_eq!(toks[0], toks[1], "NFKC-equivalent values share one token");
}

// --- overlap, adjacency, multi-entity, token consistency -----------------------

#[test]
fn multi_entity_adjacent_values_without_separator_leave_no_raw_digits() {
    // When a phone runs directly into an email-shaped run, overlap resolution
    // keeps the wider span — the digits must still not survive in plaintext.
    let mut s = session();
    let input = "山田太郎090-1234-5678a@b.co.jp";
    let (masked, n) = mask_and_assert_no_raw_leak(&mut s, input);
    assert!(
        n >= 2,
        "name plus the merged span must be detected ({n} found)"
    );
    assert!(
        !masked.contains("090-1234-5678"),
        "digits inside the merged span must be masked"
    );
    assert!(
        !masked.contains("a@b.co.jp"),
        "the adjacent email-shaped run must not survive in plaintext"
    );
    assert!(tokens(&masked).len() >= 2);
}

#[test]
fn multi_entity_same_value_keeps_one_token_across_occurrences() {
    let mut s = session();
    let (masked, n) = mask_and_assert_no_raw_leak(&mut s, "山田太郎と090-1234-5678と山田太郎");
    assert_eq!(n, 3);
    let toks = tokens(&masked);
    assert_eq!(toks.len(), 3);
    assert_eq!(toks[0], toks[2], "repeated name keeps its token");
    assert_ne!(toks[0], toks[1], "different kinds get different tokens");
}

#[test]
fn multi_entity_different_values_get_different_tokens() {
    let mut s = session();
    let (masked, n) = mask_and_assert_no_raw_leak(&mut s, "090-1234-5678 と 03-1234-5678");
    assert_eq!(n, 2);
    let toks = tokens(&masked);
    assert_eq!(toks.len(), 2);
    assert_ne!(toks[0], toks[1], "distinct values must not share a token");
}

#[test]
fn masking_is_idempotent_within_a_session() {
    let mut s = session();
    let input = "山田太郎: 090-1234-5678";
    let (first, _) = s.masked(input).expect("first mask");
    let (second, result2) = s.masked(&first).expect("second mask");
    assert_eq!(first, second, "re-masking masked output must be a no-op");
    assert!(result2.entities.is_empty(), "tokens are not re-detected");
}

#[test]
fn dictionary_term_with_honorific_masks() {
    let mut s = session();
    let (masked, n) = mask_and_assert_no_raw_leak(&mut s, "山田太郎さん");
    assert_eq!(n, 1);
    assert!(masked.ends_with("さん"));
}

#[test]
fn detection_is_deterministic_across_fresh_sessions() {
    // Guarantee scope: identical input -> identical detection counts in two
    // independent sessions (token labels themselves are per-session).
    let input = "山田太郎と090-1234-5678とa@b.co.jp";
    let dict = UserDictionary::from_terms([("山田太郎".to_string(), EntityType::Person)]);
    let n1 = mask::detect::detect(input, Some(&dict), None)
        .entities
        .len();
    let n2 = mask::detect::detect(input, Some(&dict), None)
        .entities
        .len();
    assert_eq!(n1, n2);
    assert_eq!(n1, 3);
    // Pin rule detection to a fixed expected count: comparing two runs against
    // each other cannot catch nondeterminism, but a fixed value fails on it.
    assert_eq!(run_rule_detection(input).len(), 2, "phone + email");
    assert_eq!(run_rule_detection(input).len(), 2, "repeat run, same count");
}

// --- conservative / fail-closed library behavior --------------------------------

#[test]
fn conservative_key_shaped_string_is_masked_and_reported_as_suspicion() {
    let mut s = Session::new(UserDictionary::new(), false);
    let key = "ghp_A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvWx";
    let input = format!("api_key={key} と 山田様");
    let (masked, _, suspicions) = s
        .masked_conservatively(&input)
        .expect("conservative masking must not fail");
    assert!(
        !suspicions.is_empty(),
        "the key-shaped string must be reported"
    );
    assert!(!tokens(&masked).is_empty(), "something must be masked");
    assert!(
        !masked.contains(key),
        "the raw key must not survive in masked output"
    );
    assert!(
        !masked.contains(&key[..12]),
        "the characteristic prefix of the key must not survive in masked output"
    );
}

#[test]
fn restore_with_empty_map_keeps_token_verbatim_and_warns() {
    // Fail-closed: an unmapped token is never fabricated into a value; it
    // stays verbatim and the warning names the count only.
    let empty = PseudonymMap::new();
    let result = mask::restore::restore("⟦電話1⟧ です", &empty);
    assert!(
        result.text.contains('⟦'),
        "unmapped token must not be dropped silently"
    );
    assert!(!result.warnings.is_empty(), "a warning must be emitted");
}

// --- CLI fail-closed ------------------------------------------------------------

/// An empty config so no test ever reads the machine's own.
fn isolated_config() -> std::path::PathBuf {
    common::temp_file("adv-isolated.toml", "")
}

/// Every `MASK_*` variable the product code reads (from `grep -rhoE "MASK_[A-Z_]+" src/`),
/// removed from the child environment so it never inherits the host's own settings.
const MASK_ENV_VARS: &[&str] = &[
    "MASK_CONFIG",
    "MASK_DICTIONARY",
    "MASK_JUDGE_ALLOW_REMOTE",
    "MASK_JUDGE_COMMAND",
    "MASK_JUDGE_CONTEXT_CHARS",
    "MASK_JUDGE_ENDPOINT",
    "MASK_JUDGE_MODEL",
    "MASK_JUDGE_TIMEOUT_SECONDS",
    "MASK_OCR_MODELS",
    "MASK_SESSION_CAPACITY",
    "MASK_STRUCTURE_COMMAND",
    "MASK_STRUCTURE_DICTIONARY",
    "MASK_STRUCTURE_TIMEOUT_SECONDS",
    "MASK_UPDATE_URL",
    "MASK_USE_NER",
];

fn binary_with_config(config: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mask"));
    for var in MASK_ENV_VARS {
        command.env_remove(var);
    }
    command.env("MASK_CONFIG", config);
    command
}

fn run_cli(config: &std::path::Path, args: &[&str], stdin: Option<&[u8]>) -> (i32, String, String) {
    let mut cmd = binary_with_config(config);
    cmd.args(args);
    let out = match stdin {
        Some(bytes) => {
            let mut child = cmd
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn");
            child.stdin.as_mut().unwrap().write_all(bytes).unwrap();
            child.wait_with_output().unwrap()
        }
        None => cmd.stdin(Stdio::null()).output().expect("run"),
    };
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// The synthetic PII marker used across CLI cases.
const PII: &str = "090-1234-5678";

#[test]
fn cli_invalid_utf8_stdin_fails_closed_without_echoing_input() {
    let config = isolated_config();
    let mut bytes = b"\xff\xfe bad \x80 ".to_vec();
    bytes.extend_from_slice(PII.as_bytes());
    let (code, stdout, stderr) = run_cli(&config, &["check", "--no-color"], Some(&bytes));
    assert_ne!(code, 0, "invalid UTF-8 input must exit non-zero");
    assert!(stdout.is_empty(), "no stdout on failure");
    assert!(
        !stdout.contains(PII) && !stderr.contains(PII),
        "no plaintext echo"
    );
}

#[test]
fn cli_missing_config_fails_closed() {
    let (code, stdout, stderr) = run_cli(
        std::path::Path::new("/nonexistent/adv-missing.toml"),
        &[
            "--config",
            "/nonexistent/adv-missing.toml",
            "check",
            "--no-color",
            PII,
        ],
        None,
    );
    assert_ne!(code, 0);
    assert!(stdout.is_empty());
    assert!(!stderr.contains(PII), "error must not echo the input value");
}

#[test]
fn cli_corrupt_config_fails_closed() {
    let config = common::temp_file("adv-corrupt.toml", "this is [ not toml {{{");
    let (code, stdout, _) = run_cli(
        &config,
        &[
            "--config",
            config.to_str().unwrap(),
            "check",
            "--no-color",
            PII,
        ],
        None,
    );
    assert_ne!(code, 0);
    assert!(stdout.is_empty());
}

#[test]
fn cli_config_pointing_at_missing_dictionary_fails_closed() {
    let config = common::temp_file(
        "adv-nodict.toml",
        "[mask]\nuse_ner = false\ndictionary = \"/nonexistent/adv-dict.tsv\"\n",
    );
    let (code, stdout, _) = run_cli(
        &config,
        &[
            "--config",
            config.to_str().unwrap(),
            "check",
            "--no-color",
            PII,
        ],
        None,
    );
    assert_ne!(code, 0);
    assert!(stdout.is_empty());
}

#[test]
fn cli_audit_of_missing_file_fails_closed() {
    let config = isolated_config();
    let (code, stdout, _) = run_cli(
        &config,
        &["audit", "--no-color", "/nonexistent/adv-file.txt"],
        None,
    );
    assert_ne!(code, 0);
    assert!(stdout.is_empty());
}

#[test]
fn cli_mask_refuses_to_overwrite_and_leaves_original_intact() {
    let config = isolated_config();
    let dir = common::temp_dir("adv-collision");
    // Make the would-be `_masked` output path exist as a directory.
    std::fs::create_dir_all(dir.join("notes_masked.txt")).unwrap();
    std::fs::write(dir.join("notes.txt"), format!("電話 {PII}\n")).unwrap();
    let out = binary_with_config(&config)
        .current_dir(&dir)
        .args(["--no-color", "notes.txt"])
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert!(
        !out.status.success(),
        "must refuse when output path is taken"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains(PII), "no plaintext on stdout");
    let original = std::fs::read_to_string(dir.join("notes.txt")).unwrap();
    assert!(
        original.contains(PII),
        "the original file is never modified"
    );
}

#[test]
fn cli_check_empty_argument_succeeds_with_zero_entities() {
    let config = isolated_config();
    let (code, _, stderr) = run_cli(&config, &["check", "--no-color", ""], None);
    assert_eq!(code, 0);
    assert!(
        stderr.contains("0 entities"),
        "empty input must report zero entities"
    );
}

#[test]
fn cli_check_bom_crlf_stdin_masks_value() {
    let config = isolated_config();
    let stdin = "\u{feff}line\r\n090-1234-5678\r\n".as_bytes();
    let (code, stdout, _) = run_cli(&config, &["check", "--no-color"], Some(stdin));
    assert_eq!(code, 0);
    assert!(stdout.contains('⟦'), "masked stdout must contain a token");
    assert!(
        !stdout.contains(PII),
        "masked stdout must not contain the raw value"
    );
}
