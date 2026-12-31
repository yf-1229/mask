//! Regression pins for the notation-variant leaks (2026-12-31 audit):
//! 7 perspectives, 27 synthetic cases. Every case asserts that the raw value
//! (and its de-decorated core) does not survive masking. Values are synthetic;
//! assert messages carry only the case label, never the value.

use mask::detect::dictionary::UserDictionary;
use mask::Session;

/// Mask `input` through the conservative entrance and assert that none of
/// `forbidden` (the raw value as written, its core with decorations removed,
/// and any fragment a partial mask would leave behind) survives.
fn assert_no_leak(label: &str, input: &str, forbidden: &[&str]) {
    let mut session = Session::new(UserDictionary::new(), false);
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

/// Same as [`assert_no_leak`], plus the masked output must still parse as a
/// JSON document: the mask token is plain UTF-8 inside a JSON string, so
/// replacing a `\uXXXX` escape sequence must not break the document.
fn assert_no_leak_json(label: &str, input: &str, forbidden: &[&str]) {
    let mut session = Session::new(UserDictionary::new(), false);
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

// --- 1. full-width symbols in email-like forms (3) ---------------------------

#[test]
fn fullwidth_email_all_fullwidth() {
    let raw = "ｕｓｅｒ＠ｅｘａｍｐｌｅ．ｃｏｍ";
    assert_no_leak(
        "fullwidth_email_all_fullwidth",
        &format!("連絡先は {raw} です"),
        &[raw, "user@example.com"],
    );
}

#[test]
fn fullwidth_email_fullwidth_at() {
    let raw = "user＠example.com";
    assert_no_leak(
        "fullwidth_email_fullwidth_at",
        &format!("mail: {raw}"),
        &[raw, "user@example.com"],
    );
}

#[test]
fn fullwidth_email_fullwidth_dot_plus() {
    let raw = "ｔａｒｏ．ｙａｍａｄａ＋ｗｏｒｋ＠ｅｘａｍｐｌｅ．ｃｏ．ｊｐ";
    assert_no_leak(
        "fullwidth_email_fullwidth_dot_plus",
        &format!("担当 {raw}"),
        &[raw, "taro.yamada+work@example.co.jp"],
    );
}

// --- 2. zero-width characters inserted inside a value (4) --------------------

#[test]
fn zero_width_inside_email_local() {
    let raw = "us\u{200B}er@example.com";
    assert_no_leak(
        "zero_width_inside_email_local",
        &format!("連絡先 {raw}"),
        &[raw, "user@example.com"],
    );
}

#[test]
fn zero_width_inside_phone() {
    let raw = "090\u{200D}-1234-5678";
    assert_no_leak(
        "zero_width_inside_phone",
        &format!("電話 {raw}"),
        &[raw, "09012345678"],
    );
}

#[test]
fn zero_width_inside_card() {
    let raw = "4242\u{FEFF}4242 4242 4242";
    assert_no_leak(
        "zero_width_inside_card",
        &format!("カード {raw}"),
        &[raw, "4242424242424242"],
    );
}

#[test]
fn zero_width_inside_key_shaped_string() {
    let raw = "ghp_\u{2060}A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUv";
    assert_no_leak(
        "zero_width_inside_key_shaped_string",
        &format!("鍵: {raw}"),
        &[raw, "ghp_A1b2C3d4E5f6G7h8I9j0KlMnOpQrStUv", "ghp_"],
    );
}

// --- 3. homoglyph substitution (3) -------------------------------------------

#[test]
fn homoglyph_cyrillic_a_in_domain() {
    let raw = "user@ex\u{0430}mple.com";
    assert_no_leak(
        "homoglyph_cyrillic_a_in_domain",
        &format!("mail {raw}"),
        &[raw, "user@example.com"],
    );
}

#[test]
fn homoglyph_cyrillic_a_in_local() {
    let raw = "t\u{0430}ro@example.com";
    assert_no_leak(
        "homoglyph_cyrillic_a_in_local",
        &format!("mail {raw}"),
        &[raw, "taro@example.com"],
    );
}

#[test]
fn homoglyph_cyrillic_o_in_tld() {
    let raw = "user@example.c\u{043E}m";
    assert_no_leak(
        "homoglyph_cyrillic_o_in_tld",
        &format!("mail {raw}"),
        &[raw, "user@example.com"],
    );
}

// --- 4. further separator variants (4) ----------------------------------------

#[test]
fn separator_wave_dash() {
    let raw = "090〜1234〜5678";
    assert_no_leak(
        "separator_wave_dash",
        &format!("電話 {raw}"),
        &[raw, "09012345678"],
    );
}

#[test]
fn separator_figure_dash() {
    let raw = "090\u{2012}1234\u{2012}5678";
    assert_no_leak(
        "separator_figure_dash",
        &format!("電話 {raw}"),
        &[raw, "09012345678"],
    );
}

#[test]
fn separator_katakana_middle_dot() {
    let raw = "090・1234・5678";
    assert_no_leak(
        "separator_katakana_middle_dot",
        &format!("電話 {raw}"),
        &[raw, "09012345678"],
    );
}

#[test]
fn separator_ascii_dot_card() {
    let raw = "4242.4242.4242.4242";
    assert_no_leak(
        "separator_ascii_dot_card",
        &format!("カード {raw}"),
        &[raw, "4242424242424242"],
    );
}

// --- 5. split by newline / tab (3) --------------------------------------------

#[test]
fn split_email_across_newline() {
    let raw = "user@\nexample.com";
    assert_no_leak(
        "split_email_across_newline",
        &format!("連絡先 {raw} まで"),
        &[raw, "user@example.com"],
    );
}

#[test]
fn split_phone_across_newline() {
    let raw = "090-1234\n-5678";
    assert_no_leak(
        "split_phone_across_newline",
        &format!("電話 {raw}"),
        &[raw, "09012345678"],
    );
}

#[test]
fn split_phone_across_tabs() {
    let raw = "090\t1234\t5678";
    assert_no_leak(
        "split_phone_across_tabs",
        &format!("電話 {raw}"),
        &[raw, "09012345678"],
    );
}

// --- 6. combining characters (3) ----------------------------------------------

#[test]
fn combining_acute_in_local() {
    let raw = "caf\u{0301}@example.com";
    assert_no_leak(
        "combining_acute_in_local",
        &format!("mail {raw}"),
        &[raw, "cafe@example.com"],
    );
}

#[test]
fn combining_acute_inside_local() {
    let raw = "us\u{0301}er@example.com";
    assert_no_leak(
        "combining_acute_inside_local",
        &format!("mail {raw}"),
        &[raw, "user@example.com"],
    );
}

#[test]
fn combining_acute_in_domain() {
    let raw = "user@ex\u{0301}ample.com";
    assert_no_leak(
        "combining_acute_in_domain",
        &format!("mail {raw}"),
        &[raw, "user@example.com"],
    );
}

// --- extra pins: combinations of the above (2) --------------------------------

#[test]
fn extra_mynumber_with_middle_dots() {
    let raw = "1234・5678・9012";
    assert_no_leak(
        "extra_mynumber_with_middle_dots",
        &format!("番号 {raw}"),
        &[raw, "123456789012"],
    );
}

#[test]
fn extra_zero_width_inside_domain() {
    let raw = "user@ex\u{200B}ample.com";
    assert_no_leak(
        "extra_zero_width_inside_domain",
        &format!("mail {raw}"),
        &[raw, "user@example.com"],
    );
}

// --- 7. JSON \uXXXX escapes inside an embedded document (#49) (5) -----------

#[test]
fn json_escaped_name_before_honorific() {
    let raw = r"\u5c71\u7530\u592a\u90ce";
    let input = format!(r#"{{"name": "{raw}\u3055\u3093"}}"#);
    assert_no_leak_json(
        "json_escaped_name_before_honorific",
        &input,
        &[raw, r"\u5c71", r"\u7530", r"\u592a", r"\u90ce", "山田太郎"],
    );
}

#[test]
fn json_escaped_email() {
    let raw = r"\u0074\u0061\u0072\u006f@example.com";
    let input = format!(r#"{{"mail": "{raw}"}}"#);
    assert_no_leak_json(
        "json_escaped_email",
        &input,
        &[raw, r"\u0074", "taro@example.com"],
    );
}

#[test]
fn json_surrogate_pair_alongside_escaped_name() {
    let raw = r"\u5c71\u7530";
    let input = format!(r#"{{"emoji": "\ud83d\ude00", "name": "{raw}\u3055\u3093"}}"#);
    assert_no_leak_json(
        "json_surrogate_pair_alongside_escaped_name",
        &input,
        &[raw, r"\u5c71", r"\u7530", "山田"],
    );
}

#[test]
fn json_invalid_escapes_do_not_hide_name() {
    // `\uZZZZ` and a lone surrogate are not valid escapes: they stay literal in
    // the decoded view and must not stop the escaped name from being masked.
    // (No JSON-parse assertion: the input itself is not valid JSON.)
    let raw = r"\u5c71\u7530\u592a\u90ce";
    let input = format!(r#"{{"note": "\uZZZZ \ud83d", "name": "{raw}\u3055\u3093"}}"#);
    assert_no_leak(
        "json_invalid_escapes_do_not_hide_name",
        &input,
        &[raw, r"\u5c71", "山田太郎"],
    );
}

#[test]
fn json_double_escaped_name() {
    // `\\uXXXX`: the lone backslash is absorbed into the escape's span, so the
    // whole double-escaped run is masked and no `uXXXX` fragment survives.
    let raw = r"\\u5c71\\u7530\\u592a\\u90ce";
    let input = format!(r#"{{"path": "{raw}\\\\u3055\\\\u3093"}}"#);
    assert_no_leak_json(
        "json_double_escaped_name",
        &input,
        &[raw, r"\\u5c71", "u5c71", "山田太郎"],
    );
}

// --- performance smoke: a 50k-char line must not break ------------------------

#[test]
fn long_line_with_variant_email_does_not_break() {
    let mut input = "あ".repeat(50_000);
    let raw = "ｕｓｅｒ＠ｅｘａｍｐｌｅ．ｃｏｍ";
    input.push_str(&format!(" {raw}"));
    assert_no_leak(
        "long_line_with_variant_email",
        &input,
        &[raw, "user@example.com"],
    );
}

// --- 8. structure mode: kanji+kana mixed name without an honourific (#48) ------
//
// The kana given name the tagger misparses as a predicate used to survive in
// plain text whenever no honourific followed it. Driven through the public
// structure entry point, tokenizer only (no structurer, no dictionary).

#[cfg(feature = "structure")]
mod structure_mixed_name_no_honorific {
    use mask::structure::{run, TypeTable};

    /// Run structure mode on `input` and assert that none of `forbidden`
    /// survives in the masked text and that no gate refuses the run.
    fn assert_no_leak(label: &str, input: &str, forbidden: &[&str]) {
        let outcome = run(input, 64, None, TypeTable::built_in(), None)
            .unwrap_or_else(|_| panic!("case {label}: structure run failed"));
        assert!(
            !outcome.refused(),
            "case {label}: the run was refused (noun/kana/value leak reported)"
        );
        for value in forbidden {
            assert!(
                !outcome.masked.text.contains(value),
                "case {label}: a raw value survived masking"
            );
        }
    }

    /// The over-masking guard: the predicate frame around the absorbed name
    /// must stay readable.
    fn assert_frame_kept(label: &str, input: &str, kept: &[&str]) {
        let outcome = run(input, 64, None, TypeTable::built_in(), None)
            .unwrap_or_else(|_| panic!("case {label}: structure run failed"));
        assert!(!outcome.refused(), "case {label}: the run was refused");
        for value in kept {
            assert!(
                outcome.masked.text.contains(value),
                "case {label}: the frame {value} was masked away"
            );
        }
    }

    #[test]
    fn mixed_name_in_sentence_without_honorific() {
        assert_no_leak(
            "mixed_name_mid_sentence",
            "山田たろうが契約書を確認した。",
            &["山田たろう", "たろう", "山田"],
        );
    }

    #[test]
    fn mixed_name_at_sentence_end() {
        assert_no_leak(
            "mixed_name_sentence_final",
            "担当は山田たろう。",
            &["山田たろう", "たろう", "山田"],
        );
    }

    #[test]
    fn mixed_name_before_particle() {
        assert_no_leak(
            "mixed_name_before_particle",
            "山田たろうに確認した。",
            &["山田たろう", "たろう", "山田"],
        );
    }

    #[test]
    fn mixed_name_before_punctuation() {
        assert_no_leak(
            "mixed_name_before_punctuation",
            "山田たろう、と連絡があった。",
            &["山田たろう", "たろう", "山田"],
        );
    }

    #[test]
    fn mixed_name_inside_brackets() {
        assert_no_leak(
            "mixed_name_in_brackets",
            "（山田たろう）を確認した。",
            &["山田たろう", "たろう", "山田"],
        );
    }

    #[test]
    fn the_frame_around_the_absorbed_name_survives() {
        // Over-masking guard: absorbing the kana given name must not eat the
        // particle after it or the predicate frame of the sentence.
        assert_frame_kept(
            "frame_after_mixed_name",
            "山田たろうが契約書を確認した。",
            &["が", "確認した"],
        );
    }

    #[test]
    fn a_pure_predicate_ending_after_a_name_is_not_absorbed() {
        // Over-masking guard: だった is auxiliaries only — the frame, not a
        // name — so it stays outside the person token.
        assert_frame_kept("auxiliaries_after_name", "山田だった。", &["だった"]);
        assert_frame_kept("particle_after_name", "山田が来た。", &["が来た"]);
    }

    #[test]
    fn the_honorific_case_still_keeps_the_honorific() {
        // The 9247bdb behaviour must not regress: the suffix itself stays
        // outside the token while the kana given name is absorbed.
        let outcome = run(
            "山田たろうさんが契約書を確認した。",
            64,
            None,
            TypeTable::built_in(),
            None,
        )
        .expect("structure run failed");
        assert!(!outcome.refused());
        assert!(!outcome.masked.text.contains("たろう"));
        assert!(outcome.masked.text.contains("さんが"));
    }
}
