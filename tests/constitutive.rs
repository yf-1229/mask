//! Constitutive mode (`mask constitutive <a|b|f|auto>`): language-agnostic,
//! deny-by-default masking. The guarantee is constitutive — content-bearing
//! sensitive values never survive in the clear — and these tests pin both
//! the guarantee and its known limits (whitespace-only values, whitespace
//! layout as structure).

mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use mask::constitutive::{self, Mode};

const CAP: u32 = 1024;

fn run(mode: Mode, input: &[u8]) -> constitutive::Output {
    constitutive::run(mode, input, CAP).expect("run failed")
}

fn run_str(mode: Mode, input: &str) -> String {
    let out = run(mode, input.as_bytes());
    String::from_utf8(out.output).expect("A/F output is UTF-8")
}

/// Every char of an A/B output is allowlisted whitespace or inside a token.
fn assert_ab_invariant(output: &[u8], label: char) {
    let text = std::str::from_utf8(output).expect("A/B output is UTF-8");
    let mut rest = text;
    while !rest.is_empty() {
        let ch = rest.chars().next().unwrap();
        if matches!(ch, '\t' | '\n' | '\r' | ' ') {
            rest = &rest[ch.len_utf8()..];
            continue;
        }
        let end = rest
            .find('⟧')
            .map(|i| i + '⟧'.len_utf8())
            .expect("token close present");
        let candidate = &rest[..end];
        assert!(rest.starts_with('⟦'), "non-token content leaked: {rest:?}");
        let inner = candidate
            .strip_prefix('⟦')
            .and_then(|r| r.strip_suffix('⟧'))
            .unwrap();
        let digits = inner.strip_prefix(label).expect("label");
        assert!(
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()),
            "malformed token {candidate}"
        );
        rest = &rest[end..];
    }
}

/// No literal plaintext survives an F output: scan with the same shapes the
/// masker uses and require every literal slot to be empty or a token.
fn assert_no_plain_literal_f(output: &str) {
    // JSON-shaped output must still parse and hold only empty/token strings.
    if serde_json::from_str::<serde_json::Value>(output).is_ok() {
        fn walk(v: &serde_json::Value) {
            match v {
                serde_json::Value::String(s) => {
                    assert!(
                        s.is_empty() || is_v_token(s),
                        "literal string survived: {s:?}"
                    );
                }
                serde_json::Value::Array(a) => a.iter().for_each(walk),
                serde_json::Value::Object(o) => o.iter().for_each(|(k, v)| {
                    assert!(is_v_token(k), "literal key survived: {k:?}");
                    walk(v);
                }),
                _ => panic!("bare literal survived in JSON output"),
            }
        }
        walk(&serde_json::from_str(output).unwrap());
        return;
    }
    // logfmt / delimited: every whitespace-separated word must be token(s)
    // joined by `=`/delimiters; simplest robust check: no alphabetic content
    // outside tokens.
    let mut rest = output;
    while let Some(open) = rest.find('⟦') {
        let before = &rest[..open];
        assert!(
            before
                .chars()
                .all(|c| { matches!(c, ' ' | '\t' | '\n' | '\r' | '=' | ',' | '"' | '⟧') }),
            "plaintext before token: {before:?}"
        );
        let close = rest[open..].find('⟧').expect("close") + open;
        rest = &rest[close + '⟧'.len_utf8()..];
    }
    assert!(
        rest.chars()
            .all(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '=' | ',' | '"')),
        "plaintext after last token: {rest:?}"
    );
}

fn is_v_token(s: &str) -> bool {
    s.strip_prefix('⟦')
        .and_then(|r| r.strip_suffix('⟧'))
        .and_then(|i| i.strip_prefix('V'))
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

// --- invariants ---------------------------------------------------------------

#[test]
fn mode_a_output_is_whitespace_plus_tokens_only_multilanguage() {
    let samples = [
        "本日は晴れです", // no whitespace: 1 token
        "Call Alice now", // 3 tokens + spaces
        "مرحبا بالعالم",  // RTL Arabic
        "שלום עולם",      // RTL Hebrew
        " Kecskék ¬ \u{200B}ZWJ 👨‍👩‍👧‍👦 emoji",
        "éclair combining",                    // combining mark
        "中文测试",                            // no whitespace CJK
        "тайский текст",                       // Cyrillic
        "full‑width ‱ and　ideographic space", // NBSP / full-width space are content
    ];
    for s in samples {
        let out = run_str(Mode::A, s);
        assert_ab_invariant(out.as_bytes(), 'T');
        // no content char of the input survives
        for ch in s.chars() {
            if matches!(ch, '\t' | '\n' | '\r' | ' ') {
                continue;
            }
            assert!(!out.contains(ch), "content char {ch:?} survived");
        }
    }
}

#[test]
fn mode_b_output_is_allowlisted_bytes_plus_tokens_only() {
    let inputs: &[&[u8]] = &[
        b"Call Alice now",
        b"\xff\xfe binary \x00\x01 mix",
        "日本語と絵文字👨‍👩‍👧‍👦".as_bytes(),
        b"\x09\x0a\x0d\x20",
    ];
    for input in inputs {
        let out = run(Mode::B, input);
        assert_ab_invariant(&out.output, 'B');
    }
}

#[test]
fn mode_f_leaves_no_literal_plaintext_keys_included() {
    let samples = [
        r#"{"user":"Taro Yamada","age":30,"admin":true,"note":null,"tags":["a","b"],"nested":{"k":"v"},"esc":"a\"b\\c","empty":""}"#,
        "name,age,city\nAlice,30,Tokyo\n\"Doe, John\",25,\"New\nYork\"\n",
        "col1\tcol2\nv1\tv2\n",
        "level=info msg=\"hello world\" ok=true empty=\n",
        "not structured at all, just prose with = sign maybe",
    ];
    for s in samples {
        let out = run_str(Mode::F, s);
        assert_no_plain_literal_f(&out);
    }
}

// --- multilingual content is masked --------------------------------------------

#[test]
fn content_classes_are_all_masked_in_a() {
    // control chars, combining marks, ZWJ emoji, RTL marks, NBSP, full-width
    // punctuation: every one of these is content, never allowlisted
    let nasty = "a\u{0000}b\u{200D}c\u{202E}d\u{00A0}e\u{3001}f\u{FE0F}g";
    let out = run_str(Mode::A, nasty);
    assert_eq!(out.matches('⟦').count(), 1, "whole run is one token: {out}");
    assert_ab_invariant(out.as_bytes(), 'T');
}

// --- identity -------------------------------------------------------------------

#[test]
fn identical_strings_share_a_token_and_variants_do_not() {
    let out = run_str(Mode::A, "ﬁle file ﬁle"); // U+FB01 vs ASCII "file"
    let tokens: Vec<&str> = out.split(' ').collect();
    assert_eq!(tokens.len(), 3);
    assert_eq!(tokens[0], tokens[2], "same byte string = same token");
    assert_ne!(
        tokens[0], tokens[1],
        "NFKC-equivalent spelling is a different token"
    );
}

#[test]
fn roundtrip_restores_input_exactly() {
    let inputs: &[&[u8]] = &[
        b"Call Alice now",
        "本日は晴れです。\n次の行。\tTAB".as_bytes(),
        "👨‍👩‍👧‍👦家族 with é and ‱".as_bytes(),
        b"\xff\xfe\x00 binary \x80",
        b"",
        b"   ",
        br#"{"k":"v","n":[1,2,{"x":null}]}"#,
        // a string and a bare literal with identical text must not collide:
        // the string keeps its quotes, the literal stays bare, on restore
        br#"{"a":"5","b":5,"c":"5"}"#,
    ];
    for input in inputs {
        for mode in [Mode::A, Mode::B, Mode::F, Mode::Auto] {
            if mode == Mode::A && std::str::from_utf8(input).is_err() {
                continue;
            }
            let out = run(mode, input);
            let restored = constitutive::restore(&out.output, &out.mapping);
            assert_eq!(&restored, input, "roundtrip mismatch mode {mode:?}");
        }
    }
}

// --- invalid UTF-8 ---------------------------------------------------------------

#[test]
fn invalid_utf8_a_refuses_b_masks_auto_and_f_fall_back_to_b() {
    let bad: &[u8] = b"ab\xff cd";
    assert!(matches!(
        constitutive::run(Mode::A, bad, CAP),
        Err(constitutive::Error::InvalidUtf8)
    ));
    let b = run(Mode::B, bad);
    assert_ab_invariant(&b.output, 'B');
    assert_eq!(b.path, constitutive::Path::B);
    let auto = run(Mode::Auto, bad);
    assert_eq!(auto.path, constitutive::Path::B);
    let f = run(Mode::F, bad);
    assert_eq!(f.path, constitutive::Path::B);
}

// --- mode F details ---------------------------------------------------------------

#[test]
fn f_json_masks_keys_values_numbers_literals_and_keeps_parseable() {
    let input = r#"{ "user" : "Taro", "age" : 30, "ok" : true, "x" : null,
        "arr" : [1, "two", {"deep": "v"}], "esc" : "a\"b\\u0041", "e" : "" }"#;
    let out = run_str(Mode::F, input);
    assert_eq!(
        run(Mode::F, input.as_bytes()).path,
        constitutive::Path::F(constitutive::Format::Json)
    );
    // still valid JSON
    assert!(serde_json::from_str::<serde_json::Value>(&out).is_ok());
    // numbers / true / null are quoted tokens
    assert!(
        out.contains("\"⟦V"),
        "numeric/boolean/null literals become quoted tokens: {out}"
    );
    // structurally: no bare number/bool/null value survives (substring checks
    // on digits would be flaky — token ids are digit strings like ⟦V30⟧)
    fn no_bare_literals(v: &serde_json::Value) {
        match v {
            serde_json::Value::Number(_) | serde_json::Value::Bool(_) | serde_json::Value::Null => {
                panic!("bare literal survived in JSON output: {v:?}")
            }
            serde_json::Value::Array(a) => a.iter().for_each(no_bare_literals),
            serde_json::Value::Object(o) => o.values().for_each(no_bare_literals),
            _ => {}
        }
    }
    no_bare_literals(&serde_json::from_str(&out).unwrap());
    assert!(!out.contains("Taro"), "raw value survived");
    assert!(!out.contains("user"), "raw key survived");
    assert!(out.contains("\"\""), "empty string kept");
    assert_no_plain_literal_f(&out);
}

#[test]
fn f_csv_masks_header_and_quoted_cells() {
    let input = "name,note\nAlice,\"a, b\"\n\"x\"\"y\",\n";
    let out = run(Mode::F, input.as_bytes());
    assert_eq!(out.path, constitutive::Path::F(constitutive::Format::Csv));
    let text = String::from_utf8(out.output).unwrap();
    assert!(!text.contains("Alice") && !text.contains("name") && !text.contains("a, b"));
    // structure kept: same columns and rows
    assert_eq!(text.lines().count(), 3);
    assert!(text.lines().all(|l| l.matches(',').count() == 1));
    assert_no_plain_literal_f(&text);
}

#[test]
fn f_tsv_masks_all_cells() {
    let input = "a\tb\n1\t2\n";
    let out = run(Mode::F, input.as_bytes());
    assert_eq!(out.path, constitutive::Path::F(constitutive::Format::Tsv));
    let text = String::from_utf8(out.output).unwrap();
    assert!(text.contains('\t') && !text.contains('a') || text.matches('⟦').count() == 4);
    assert_no_plain_literal_f(&text);
}

#[test]
fn f_logfmt_masks_keys_values_and_quoted_values() {
    let input = "level=info msg=\"hello world\" empty=\n";
    let out = run(Mode::F, input.as_bytes());
    assert_eq!(
        out.path,
        constitutive::Path::F(constitutive::Format::Logfmt)
    );
    let text = String::from_utf8(out.output).unwrap();
    assert!(!text.contains("level") && !text.contains("info") && !text.contains("hello"));
    assert!(
        text.contains('=') && text.contains("=\"⟦V"),
        "quoted value keeps quotes: {text}"
    );
    assert!(
        text.trim_end_matches(['\r', '\n']).ends_with('='),
        "empty value stays: {text}"
    );
    assert_no_plain_literal_f(&text);
}

#[test]
fn f_falls_back_to_a_on_unparseable_and_auto_picks_f_only_when_certain() {
    let prose = "これは普通の文章です。Call Alice now.";
    let out = run(Mode::F, prose.as_bytes());
    assert_eq!(
        out.path,
        constitutive::Path::A,
        "unparseable falls back to A"
    );
    let auto = run(Mode::Auto, prose.as_bytes());
    assert_eq!(auto.path, constitutive::Path::A);
    let json = r#"{"a":1}"#;
    assert_eq!(
        run(Mode::Auto, json.as_bytes()).path,
        constitutive::Path::F(constitutive::Format::Json)
    );
}

// --- capacity ---------------------------------------------------------------------

#[test]
fn capacity_exceeded_fails_closed() {
    let result = constitutive::run(Mode::A, b"one two three", 2);
    assert!(matches!(
        result,
        Err(constitutive::Error::CapacityExceeded { capacity: 2 })
    ));
    assert!(constitutive::check_capacity(0).is_err());
    assert!(constitutive::check_capacity(1_000_001).is_err());
    assert!(constitutive::check_capacity(1_000_000).is_ok());
    assert!(constitutive::check_capacity(1).is_ok());
}

// --- id issuance ---------------------------------------------------------------

/// Numeric id out of a `⟦<label><digits>⟧` token.
fn token_id(tok: &str, label: char) -> u32 {
    tok.strip_prefix('⟦')
        .and_then(|r| r.strip_suffix('⟧'))
        .and_then(|i| i.strip_prefix(label))
        .and_then(|d| d.parse().ok())
        .expect("token shape")
}

#[test]
fn token_ids_unique_in_range_and_not_positional() {
    // 200 distinct words against capacity 1024: ids must be unique, inside
    // 1..=capacity, and must not follow first-appearance order (a random
    // permutation prefix can equal 1,2,3,... only with probability ~1/200!).
    let input = (0..200)
        .map(|i| format!("w{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let out = run(Mode::A, input.as_bytes());
    let text = String::from_utf8(out.output).unwrap();
    let ids: Vec<u32> = text.split(' ').map(|t| token_id(t, 'T')).collect();
    assert_eq!(ids.len(), 200);
    let mut uniq = ids.clone();
    uniq.sort_unstable();
    uniq.dedup();
    assert_eq!(uniq.len(), ids.len(), "duplicate token ids: {ids:?}");
    assert!(ids.iter().all(|&id| (1..=CAP).contains(&id)));
    assert_ne!(
        ids,
        (1..=200).collect::<Vec<u32>>(),
        "ids leak first-appearance order"
    );
    // mapping stays in first-appearance order and agrees with the emitted tokens
    assert_eq!(out.mapping.len(), 200);
    for (i, (tok, content)) in out.mapping.iter().enumerate() {
        assert_eq!(content, format!("w{i}").as_bytes());
        assert_eq!(token_id(tok, 'T'), ids[i]);
    }
}

#[test]
fn token_ids_are_per_run_random_but_bindings_stable() {
    // Same input twice: identical content bindings in first-appearance order,
    // but the per-run id draw must (overwhelmingly) assign different ids.
    let input = b"alpha beta gamma delta epsilon zeta eta theta";
    let out1 = run(Mode::A, input);
    let out2 = run(Mode::A, input);
    let content1: Vec<&[u8]> = out1.mapping.iter().map(|(_, c)| c.as_slice()).collect();
    let content2: Vec<&[u8]> = out2.mapping.iter().map(|(_, c)| c.as_slice()).collect();
    assert_eq!(content1, content2, "exact-match bindings are stable");
    let ids1: Vec<u32> = out1.mapping.iter().map(|(t, _)| token_id(t, 'T')).collect();
    let ids2: Vec<u32> = out2.mapping.iter().map(|(t, _)| token_id(t, 'T')).collect();
    assert_ne!(ids1, ids2, "id pool is redrawn per run");
}

// --- marker-shaped input ------------------------------------------------------------

#[test]
fn marker_shaped_input_is_tokenized_not_confused() {
    let input = "see ⟦T1⟧ and ⟦V99⟧ here";
    let out = run_str(Mode::A, input);
    assert_ab_invariant(out.as_bytes(), 'T');
    // the literal marker shapes from the input do not survive verbatim
    assert!(!out.contains("⟦T1⟧"));
    assert!(!out.contains("⟦V99⟧"));
    let restored = constitutive::restore(
        run(Mode::A, input.as_bytes()).output.as_slice(),
        &run(Mode::A, input.as_bytes()).mapping,
    );
    // (mapping of the first run; just assert shape invariants above)
    let _ = restored;
}

// --- pinned known limits -------------------------------------------------------------

#[test]
fn known_limit_whitespace_only_input_passes_through() {
    // Pinned limit: a value made of allowlisted whitespace alone is not
    // content and survives as-is (documented in README).
    let out = run_str(Mode::A, "  \n\t ");
    assert_eq!(out, "  \n\t ");
    // ...while punctuation-only input is content and is masked.
    let out = run_str(Mode::A, "!!!???");
    assert_eq!(out.matches('⟦').count(), 1);
    assert!(!out.contains('!'));
}

// --- CLI level -----------------------------------------------------------------------

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mask"));
    command.env(
        "MASK_CONFIG",
        common::temp_file("constitutive-cli.toml", ""),
    );
    command
}

fn run_cli(args: &[&str], stdin_bytes: &[u8]) -> std::process::Output {
    let mut child = binary()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("cannot run mask");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_bytes)
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn cli_constitutive_stdin_stdout_contract() {
    let out = run_cli(&["constitutive", "a"], b"Call Alice now");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.matches('⟦').count(), 3);
    assert!(stdout.contains(' '));
    assert!(!stdout.contains("Alice"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("constitutive a"),
        "stderr summary: {stderr}"
    );
}

#[test]
fn cli_capacity_exceeded_writes_nothing_to_stdout() {
    let out = run_cli(&["constitutive", "a", "--capacity", "2"], b"one two three");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "fail-closed: no partial output");
}

#[test]
fn cli_capacity_exceeded_f_mode_writes_nothing_to_stdout() {
    let out = run_cli(&["constitutive", "f", "--capacity", "1"], b"a,b\n1,2\n");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "fail-closed: no partial output");
}

#[test]
fn cli_capacity_boundary_values_rejected() {
    for n in ["0", "1000001"] {
        let out = run_cli(&["constitutive", "a", "--capacity", n], b"x");
        assert_eq!(out.status.code(), Some(2), "--capacity {n} rejected");
        assert!(out.stdout.is_empty());
    }
    let out = run_cli(&["constitutive", "a", "--capacity", "1000000"], b"x");
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn cli_invalid_mode_and_unknown_args_rejected() {
    let out = run_cli(&["constitutive", "z"], b"x");
    assert_eq!(out.status.code(), Some(2));
    let out = run_cli(&["constitutive", "a", "--bogus"], b"x");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
}

#[test]
fn cli_mode_a_rejects_invalid_utf8_without_output() {
    let out = run_cli(&["constitutive", "a"], b"ab\xff");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let out = run_cli(&["constitutive", "b"], b"ab\xff");
    assert_eq!(out.status.code(), Some(0));
    assert!(!out.stdout.is_empty());
}
