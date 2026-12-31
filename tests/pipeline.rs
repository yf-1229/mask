//! Pipeline tests: rules, dictionary, replacement, restore, canary gates.

mod common;

use common::{canaries, dict_file};
use mask::detect::detect;
use mask::detect::dictionary::UserDictionary;
use mask::detect::ner::NativeNer;
use mask::detect::rules::run_rule_detection;
use mask::replace::{mask_text, PseudonymMap};
use mask::restore::{audit_output, levenshtein, restore, restore_stream_buffer};
use mask::types::{DetectionResult, Entity, EntityType, Source};
use mask::Session;

fn types_with_text(entities: &[Entity]) -> Vec<(EntityType, String)> {
    entities.iter().map(|e| (e.kind, e.text.clone())).collect()
}

fn ent(kind: EntityType, start: usize, end: usize, text: &str) -> Entity {
    Entity::new(kind, start, end, text, 1.0, Source::Rule)
}

fn session_with(terms: &[(&str, EntityType)]) -> Session {
    let dictionary =
        UserDictionary::from_terms(terms.iter().map(|(term, kind)| (term.to_string(), *kind)));
    Session::new(dictionary, false)
}

// --- rules -------------------------------------------------------------------

#[test]
fn rule_email() {
    let found = types_with_text(&run_rule_detection(
        "連絡先は taro.yamada+Work@example.co.jp まで",
    ));
    assert!(found.contains(&(EntityType::Email, "taro.yamada+Work@example.co.jp".into())));
}

#[test]
fn rule_phone_hyphen() {
    let found = types_with_text(&run_rule_detection("電話は090-1234-5678です"));
    assert!(found.contains(&(EntityType::Phone, "090-1234-5678".into())));
}

#[test]
fn rule_phone_parenthesised() {
    let found = types_with_text(&run_rule_detection("(03) 1234-5678 に電話"));
    assert!(found.contains(&(EntityType::Phone, "(03) 1234-5678".into())));
}

#[test]
fn rule_phone_fullwidth_hyphen() {
    // U+FF0D, not U+2010: this is the hyphen an IME and a spreadsheet emit.
    for text in ["０９０－１２３４－５６７８", "090－1234－5678"] {
        let found = types_with_text(&run_rule_detection(&format!("電話は{text}です")));
        assert!(
            found.contains(&(EntityType::Phone, text.to_string())),
            "full-width hyphen phone {text} was not detected: {found:?}"
        );
    }
}

#[test]
fn rule_phone_international() {
    for (text, expected) in [
        ("+81 90 1234 5678", "+81 90 1234 5678"),
        ("+81-90-1234-5678", "+81-90-1234-5678"),
    ] {
        let found = types_with_text(&run_rule_detection(&format!("連絡先は {text} です")));
        assert!(
            found.contains(&(EntityType::Phone, expected.to_string())),
            "international phone {text} was not detected: {found:?}"
        );
    }
}

#[test]
fn rule_postal_and_address() {
    let found = types_with_text(&run_rule_detection(
        "〒160-0022 東京都新宿区新宿三丁目1番1号サカエビル203",
    ));
    let addresses: Vec<&str> = found
        .iter()
        .filter(|(kind, _)| *kind == EntityType::Address)
        .map(|(_, text)| text.as_str())
        .collect();
    assert!(!addresses.is_empty());
    assert!(addresses.iter().any(|a| a.contains("東京都新宿区")));
}

#[test]
fn rule_ward_only_address() {
    let found = types_with_text(&run_rule_detection(
        "港区赤坂一丁目2番3号のマンション103号室です",
    ));
    assert!(found
        .iter()
        .any(|(kind, text)| *kind == EntityType::Address && text.contains("赤坂")));
}

#[test]
fn rule_bank_account() {
    let found = types_with_text(&run_rule_detection("普通 1234567 に振込"));
    assert!(found.contains(&(EntityType::Account, "普通 1234567".into())));
}

#[test]
fn rule_card_number() {
    let found = types_with_text(&run_rule_detection("カードは4242-4242-4242-4242"));
    assert!(
        found
            .iter()
            .any(|(kind, text)| *kind == EntityType::Card && text.contains("4242")),
        "a card number must be typed Card, not Account: {found:?}"
    );
}

#[test]
fn rule_card_and_account_stay_distinct() {
    let found = types_with_text(&run_rule_detection(
        "口座番号は 1234567、カード番号は 4111 1111 1111 1111 です",
    ));
    assert!(found.contains(&(EntityType::Account, "1234567".into())));
    assert!(found.contains(&(EntityType::Card, "4111 1111 1111 1111".into())));
    // The 12-digit MyNumber rule also fires on a prefix of a 16-digit card;
    // merge() keeps the longer Card span, so that overlap is expected here.
    assert!(
        !found
            .iter()
            .any(|(kind, text)| *kind == EntityType::Account && text == "4111 1111 1111 1111"),
        "the whole card was labelled as an account: {found:?}"
    );
}

/// Regression pin for issue #47: the card rule used to require a separator
/// between every group of four digits, so a card number typed as one
/// contiguous 16-digit run (`4242424242424242`) stayed in plaintext.
#[test]
fn rule_card_number_without_separators() {
    for text in [
        "カードは4242424242424242",
        "4242424242424242はカードです", // at the start of the text
        "カードは 4242424242424242。",  // at the end, next to punctuation
        "（4242424242424242）",         // wrapped in punctuation
    ] {
        let found = types_with_text(&run_rule_detection(text));
        assert!(
            found.contains(&(EntityType::Card, "4242424242424242".into())),
            "contiguous 16-digit card was not detected in {text:?}: {found:?}"
        );
    }

    let mut session = Session::new(UserDictionary::default(), true);
    let (masked, _result, _hints) = session
        .masked_conservatively("カードは4242424242424242です")
        .expect("masks");
    assert!(!masked.contains("4242424242424242"), "{masked}");
    assert!(!masked.contains("4242"), "{masked}");
}

/// Same regression for the MyNumber rule: 12 contiguous digits
/// (`123456789012`) were left unmasked when the separator was mandatory.
#[test]
fn rule_mynumber_without_separators() {
    for text in [
        "マイナンバーは123456789012",
        "123456789012が私の番号です", // at the start of the text
        "私の番号は 123456789012。",  // at the end, next to punctuation
    ] {
        let found = types_with_text(&run_rule_detection(text));
        assert!(
            found.contains(&(EntityType::Account, "123456789012".into())),
            "contiguous 12-digit MyNumber was not detected in {text:?}: {found:?}"
        );
    }

    let mut session = Session::new(UserDictionary::default(), true);
    let (masked, _result, _hints) = session
        .masked_conservatively("マイナンバーは123456789012です")
        .expect("masks");
    assert!(!masked.contains("123456789012"), "{masked}");
}

/// The separated spellings must keep working exactly as before the fix:
/// the separator became optional, not required.
#[test]
fn rule_card_and_mynumber_with_separators_still_detected() {
    let found = types_with_text(&run_rule_detection(
        "カードは4242-4242-4242-4242、番号は1234-5678-9012です",
    ));
    assert!(found.contains(&(EntityType::Card, "4242-4242-4242-4242".into())));
    assert!(found.contains(&(EntityType::Account, "1234-5678-9012".into())));
}

/// A digit run longer than the pattern must be masked whole, never partially:
/// the right-guard extension binds the entire run, so no tail of the number
/// survives in plaintext.
#[test]
fn longer_digit_runs_are_masked_whole_not_partially() {
    // 17 digits: the card pattern matches the first 16, the extension must
    // swallow the 17th instead of leaving it in the clear.
    let card17 = "42424242424242424";
    let found = types_with_text(&run_rule_detection(&format!("カードは{card17}")));
    assert!(
        found.contains(&(EntityType::Card, card17.into())),
        "the 17-digit run must be one Card span: {found:?}"
    );

    // 13 digits: same for the 12-digit MyNumber rule.
    let my13 = "1234567890123";
    let found = types_with_text(&run_rule_detection(&format!("番号は{my13}")));
    assert!(
        found.contains(&(EntityType::Account, my13.into())),
        "the 13-digit run must be one span: {found:?}"
    );

    let mut session = Session::new(UserDictionary::default(), true);
    let (masked, _result, _hints) = session
        .masked_conservatively(&format!("カードは{card17}、番号は{my13}"))
        .expect("masks");
    assert!(!masked.contains(card17), "{masked}");
    assert!(!masked.contains(my13), "{masked}");
    assert!(!masked.contains("4242"), "{masked}");
    assert!(!masked.contains("123456"), "{masked}");
}

/// A number re-mentioned with one more digit is the same number, not a
/// different word: the rule extends over the digit run instead of dropping the
/// occurrence, so the second mention is bound and masked too.
#[test]
fn a_number_with_an_extra_digit_is_still_masked() {
    let text = "連絡先 090-1234-5678 / 予備 090-1234-56785\n";
    let found = types_with_text(&run_rule_detection(text));
    assert!(
        found
            .iter()
            .any(|(kind, value)| *kind == EntityType::Phone && value == "090-1234-56785"),
        "the longer run must be bound: {found:?}"
    );

    let mut session = Session::new(UserDictionary::default(), true);
    let (masked, _result, _hints) = session.masked_conservatively(text).expect("masks");
    assert!(!masked.contains("090-1234-5678"), "{masked}");
}

#[test]
fn rule_dates_are_not_phone_numbers() {
    let found = types_with_text(&run_rule_detection(
        "納期は 2019-04-01 です。第2019-04号ではありません",
    ));
    assert!(!found
        .iter()
        .any(|(kind, text)| *kind == EntityType::Phone && text.contains("2019-04-01")));
}

#[test]
fn rule_recall_on_canaries() {
    let mut hits = 0usize;
    let mut misses: Vec<String> = Vec::new();
    for canary in canaries() {
        let found = types_with_text(&run_rule_detection(&canary.text));
        for (kind, value) in &canary.expected {
            if matches!(*kind, EntityType::Person | EntityType::Org) {
                continue; // name detection territory
            }
            let hit = found
                .iter()
                .any(|(k, t)| k == kind && t.contains(value.as_str()));
            if hit {
                hits += 1;
            } else {
                misses.push(format!("{}: {kind:?} {value:?}", canary.name));
            }
        }
    }
    let total = hits + misses.len();
    let recall = hits as f64 / total as f64;
    assert!(recall >= 0.95, "rule recall {recall:.2} misses: {misses:?}");
}

// --- dictionary --------------------------------------------------------------

#[test]
fn dictionary_exact_term_round_trips() {
    let mut session = session_with(&[("山田太郎", EntityType::Person)]);
    let (masked, result) = session
        .masked("昨日、山田太郎さんから電話がありました")
        .unwrap();
    assert!(result
        .entities
        .iter()
        .any(|e| e.kind == EntityType::Person && e.text == "山田太郎"));
    assert!(!masked.contains("山田太郎"));
    let restored = session.unmasked(&masked);
    assert!(restored.text.contains("山田太郎"));
}

#[test]
fn dictionary_longest_match_wins() {
    let mut session = session_with(&[
        ("山田", EntityType::Person),
        ("山田太郎", EntityType::Person),
    ]);
    let (_, result) = session.masked("山田太郎の弟の山田次郎").unwrap();
    let texts: Vec<&str> = result
        .entities
        .iter()
        .filter(|e| e.kind == EntityType::Person && e.source == Source::Dict)
        .map(|e| e.text.as_str())
        .collect();
    assert!(texts.contains(&"山田太郎"));
}

#[test]
fn dictionary_covered_substring_not_double_detected() {
    let mut session = session_with(&[
        ("山田", EntityType::Person),
        ("山田太郎", EntityType::Person),
    ]);
    let (_, result) = session.masked("山田太郎に会った").unwrap();
    let hits: Vec<&Entity> = result
        .entities
        .iter()
        .filter(|e| e.source == Source::Dict)
        .collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].text, "山田太郎");
}

#[test]
fn dictionary_load_tsv_and_missing_file() {
    let path = dict_file(&[("鈴木一郎", "person"), ("○○銀行", "org")]);
    let dictionary = UserDictionary::load(&path).unwrap();
    assert_eq!(dictionary.size(), 2);
    let mut session = Session::new(dictionary, false);
    let (masked, _) = session.masked("鈴木一郎は○○銀行の融資を受けた").unwrap();
    assert!(!masked.contains("鈴木一郎"));
    assert!(!masked.contains("○○銀行"));

    // A dictionary the config names but that is gone is an error: running with
    // no terms would mask less than the operator set up, silently.
    let missing = UserDictionary::load("/nonexistent/dict.tsv");
    assert!(
        missing.is_err(),
        "a missing dictionary must not read as empty"
    );
}

#[test]
fn dictionary_ignores_comments_and_unknown_types() {
    let dictionary = UserDictionary::parse("# comment\n\n山田太郎\tperson\n謎\tunknown\n");
    assert_eq!(dictionary.size(), 1);
}

// --- replacement -------------------------------------------------------------

#[test]
fn same_value_same_token() {
    let mut map = PseudonymMap::new();
    let first = map.assign(EntityType::Person, "山田太郎").unwrap();
    let second = map.assign(EntityType::Person, "山田太郎").unwrap();
    assert_eq!(first.token, second.token);
    assert_eq!(map.restore_value(&first.token), Some("山田太郎"));
}

#[test]
fn containment_variants_stay_distinct_and_restore_exactly() {
    // Both detection orders: short first, then long, and the reverse. Neither
    // may reuse the other's token, and each token must restore its own value.
    for order in [["田中", "田中町"], ["田中町", "田中"]] {
        let mut map = PseudonymMap::new();
        let first = map.assign(EntityType::Person, order[0]).unwrap();
        let second = map.assign(EntityType::Person, order[1]).unwrap();
        assert_ne!(first.token, second.token, "order {order:?}");
        assert_eq!(map.restore_value(&first.token), Some(order[0]));
        assert_eq!(map.restore_value(&second.token), Some(order[1]));
        let out = restore(&format!("{}と{}", first.token, second.token), &map);
        assert_eq!(out.text, format!("{}と{}", order[0], order[1]));
    }
}

#[test]
fn short_and_long_names_share_one_session() {
    let mut session = session_with(&[("田中", EntityType::Person), ("田中町", EntityType::Person)]);

    // Both values in one text: two distinct tokens, both restored.
    let text = "田中さんと田中町";
    let (masked, _) = session.masked(text).unwrap();
    assert_eq!(masked.matches('⟦').count(), 2, "{masked}");
    assert_eq!(session.unmasked(&masked).text, text);

    // Cross-request order too: the long value first, then the short one.
    let mut reverse = session_with(&[("田中", EntityType::Person), ("田中町", EntityType::Person)]);
    let (long, _) = reverse.masked("田中町さん").unwrap();
    let (short, _) = reverse.masked("田中さん").unwrap();
    assert_ne!(long, short);
    assert_eq!(reverse.unmasked(&long).text, "田中町さん");
    assert_eq!(reverse.unmasked(&short).text, "田中さん");
}

#[test]
fn id_pool_is_shuffled_not_sequential() {
    let mut digits: Vec<String> = Vec::new();
    for _ in 0..30 {
        let mut map = PseudonymMap::new();
        let token = map.assign(EntityType::Person, "山田太郎").unwrap().token;
        let digits_part: String = token.chars().filter(|c| c.is_ascii_digit()).collect();
        digits.push(digits_part);
    }
    digits.sort();
    digits.dedup();
    assert!(digits.len() > 5, "ids suspiciously predictable: {digits:?}");
}

#[test]
fn mask_text_shifts_spans_correctly() {
    let mut map = PseudonymMap::new();
    let text = "山田太郎は090-1234-5678に連絡した。山田太郎のFAXはない";
    let result = DetectionResult::new(
        text,
        vec![
            ent(EntityType::Person, 0, "山田太郎".len(), "山田太郎"),
            ent(
                EntityType::Phone,
                "山田太郎は".len(),
                "山田太郎は090-1234-5678".len(),
                "090-1234-5678",
            ),
            ent(
                EntityType::Person,
                text.rfind("山田太郎").unwrap(),
                text.rfind("山田太郎").unwrap() + "山田太郎".len(),
                "山田太郎",
            ),
        ],
    );
    let masked = mask_text(&result, &mut map).unwrap();
    assert!(!masked.contains("山田太郎"));
    assert!(!masked.contains("090-1234-5678"));
    assert_eq!(masked.matches('⟦').count(), 3);
}

#[test]
fn different_types_get_different_tokens() {
    let mut map = PseudonymMap::new();
    let person = map.assign(EntityType::Person, "山田").unwrap();
    let org = map.assign(EntityType::Org, "山田").unwrap();
    assert_ne!(person.token, org.token);
}

// --- restore -----------------------------------------------------------------

#[test]
fn restore_exact_token() {
    let mut map = PseudonymMap::new();
    let rec = map.assign(EntityType::Person, "山田太郎").unwrap();
    let out = restore(&format!("ご担当者は{}様ですね", rec.token), &map);
    assert_eq!(out.text, "ご担当者は山田太郎様ですね");
    assert_eq!(out.restored, 1);
    assert!(out.warnings.is_empty());
}

#[test]
fn restore_multiple_tokens() {
    let mut map = PseudonymMap::new();
    let person = map.assign(EntityType::Person, "山田太郎").unwrap();
    let address = map
        .assign(EntityType::Address, "港区赤坂一丁目2番3号")
        .unwrap();
    let out = restore(
        &format!("{}様は{}在住です", person.token, address.token),
        &map,
    );
    assert_eq!(out.text, "山田太郎様は港区赤坂一丁目2番3号在住です");
}

#[test]
fn mutated_token_is_repaired_with_a_warning() {
    let mut map = PseudonymMap::new();
    let rec = map.assign(EntityType::Person, "山田太郎").unwrap();
    let mutated = rec.token.replace('⟧', ""); // lost closing bracket
    let out = restore(&format!("担当は{mutated}です"), &map);
    assert!(out.fuzzy_repaired == 1 || !out.unresolved_tokens.is_empty());
    if out.fuzzy_repaired == 1 {
        assert_eq!(out.text, "担当は山田太郎です");
        assert!(!out.warnings.is_empty());
    }
}

#[test]
fn hallucinated_token_never_guesses_another_entity() {
    let mut map = PseudonymMap::new();
    map.assign(EntityType::Person, "山田太郎").unwrap();
    let out = restore("担当は⟦人名999⟧です", &map);
    assert!(out.text.contains("⟦人名999⟧"));
    assert!(!out.text.contains("山田太郎"));
}

#[test]
fn stream_buffer_holds_partial_tokens() {
    let (safe, keep) = restore_stream_buffer("こんにちは⟦人名");
    assert_eq!(safe, "こんにちは");
    assert_eq!(keep, "⟦人名");
    let (safe, keep) = restore_stream_buffer("こんにちは⟦人名17⟧");
    assert_eq!(safe, "こんにちは⟦人名17⟧");
    assert_eq!(keep, "");
    let (safe, keep) = restore_stream_buffer("普通のテキスト");
    assert_eq!(safe, "普通のテキスト");
    assert_eq!(keep, "");
}

#[test]
fn levenshtein_is_capped() {
    assert_eq!(levenshtein("⟦人名17⟧", "⟦人名17⟧", 2), 0);
    assert_eq!(levenshtein("⟦人名17", "⟦人名17⟧", 2), 1);
    assert!(levenshtein("あいうえおかきくけこ", "全然違う文字列です", 2) > 2);
}

#[test]
fn audit_flags_direct_leak() {
    let mut map = PseudonymMap::new();
    map.assign(EntityType::Person, "山田太郎").unwrap();
    let warnings = audit_output("担当は⟦人名999⟧です", "担当は山田太郎です", &map);
    assert!(warnings
        .iter()
        .any(|w| w.contains("beyond restored occurrences")));
}

#[test]
fn audit_flags_token_residue() {
    let mut map = PseudonymMap::new();
    map.assign(EntityType::Person, "山田太郎").unwrap();
    let warnings = audit_output("x", "残骸⟦人名999⟧残り", &map);
    assert!(warnings.iter().any(|w| w.contains("token residue")));
}

#[test]
fn restore_miss_keeps_placeholder_and_warns() {
    let mut map = PseudonymMap::new();
    map.assign(EntityType::Person, "山田太郎").unwrap();
    let out = restore("⟦住所77⟧の近くで会いましょう", &map);
    assert!(out.text.contains("⟦住所77⟧"));
    assert_eq!(out.unresolved_tokens, vec!["⟦住所77⟧".to_string()]);
    assert!(!out.warnings.is_empty());
}

// --- native name detection ---------------------------------------------------

#[test]
fn ner_finds_names_and_stops_at_honorifics() {
    let ner = NativeNer::new();
    let found = ner.scan("山田太郎様あて。佐藤花子が担当です。");
    let texts: Vec<&str> = found.iter().map(|e| e.text.as_str()).collect();
    assert!(texts.contains(&"山田太郎"), "{texts:?}");
    assert!(texts.contains(&"佐藤花子"), "{texts:?}");
}

#[test]
fn ner_can_be_disabled() {
    let mut with_ner = Session::new(UserDictionary::new(), true);
    let (_, result) = with_ner.masked("山田太郎さん").unwrap();
    assert!(result.entities.iter().any(|e| e.source == Source::Ner));

    let mut without_ner = Session::new(UserDictionary::new(), false);
    let (_, result) = without_ner.masked("山田太郎さん").unwrap();
    assert!(result.entities.iter().all(|e| e.source != Source::Ner));
}

// --- canary gates ------------------------------------------------------------

#[test]
fn canary_recall_gate_full_pipeline() {
    let mut session = Session::new(UserDictionary::new(), true);
    let mut misses: Vec<String> = Vec::new();
    for canary in canaries() {
        let (_, result) = session.masked(&canary.text).unwrap();
        for (kind, value) in &canary.expected {
            let hit = result
                .entities
                .iter()
                .any(|e| e.kind == *kind && e.text.contains(value.as_str()));
            if !hit {
                misses.push(format!("{}: {kind:?} {value:?}", canary.name));
            }
        }
    }
    assert!(misses.is_empty(), "recall misses:\n{}", misses.join("\n"));
}

#[test]
fn canary_no_raw_pii_in_masked_output() {
    let mut session = Session::new(UserDictionary::new(), true);
    for canary in canaries() {
        let (masked, _) = session.masked(&canary.text).unwrap();
        for (_, value) in &canary.expected {
            assert!(
                !masked.contains(value.as_str()),
                "{}: {value:?} leaked into masked text",
                canary.name
            );
        }
    }
}

#[test]
fn canary_masked_text_keeps_one_token_per_entity() {
    let mut session = Session::new(UserDictionary::new(), true);
    let canary = &canaries()[0];
    let (masked, _) = session.masked(&canary.text).unwrap();
    assert_eq!(masked.matches('⟦').count(), masked.matches('⟧').count());
    assert_eq!(
        masked.matches('⟦').count(),
        canary.expected.len(),
        "masked: {masked}"
    );
}

#[test]
fn canary_restore_round_trip() {
    let mut session = Session::new(UserDictionary::new(), true);
    for canary in canaries() {
        let (masked, _) = session.masked(&canary.text).unwrap();
        let out = session.unmasked(&masked);
        for (_, value) in &canary.expected {
            assert!(
                out.text.contains(value.as_str()),
                "{}: lost {value:?}",
                canary.name
            );
        }
        assert!(out.unresolved_tokens.is_empty());
    }
}

#[test]
fn canary_streaming_restore_matches_batch() {
    let mut session = Session::new(UserDictionary::new(), true);
    let canary = &canaries()[1];
    let (masked, _) = session.masked(&canary.text).unwrap();
    let chars: Vec<char> = masked.chars().collect();
    let mut emitted = String::new();
    let mut pending = String::new();
    for chunk in chars.chunks(3) {
        let buf = format!("{pending}{}", chunk.iter().collect::<String>());
        let (safe, keep) = restore_stream_buffer(&buf);
        emitted.push_str(&safe);
        pending = keep;
    }
    emitted.push_str(&pending);
    let out = session.unmasked(&emitted);
    for (_, value) in &canary.expected {
        assert!(
            out.text.contains(value.as_str()),
            "streaming lost {value:?}"
        );
    }
}

#[test]
fn audit_catches_model_mentioning_raw_pii() {
    let mut session = Session::new(UserDictionary::new(), true);
    let canary = &canaries()[0];
    let (masked, _) = session.masked(&canary.text).unwrap();
    let out = session.unmasked(&format!("{masked} 本名で言いますと山田太郎です。"));
    assert!(out
        .warnings
        .iter()
        .any(|w| w.contains("beyond restored occurrences")));
}

#[test]
fn detect_merges_longest_span_and_prefers_rules() {
    // A dictionary entry inside a longer rule span must not split that span.
    let dictionary = UserDictionary::from_terms([("ACME".to_string(), EntityType::Person)]);
    let result = detect("株式会社ACMEに連絡", Some(&dictionary), None);
    let orgs: Vec<&Entity> = result
        .entities
        .iter()
        .filter(|e| e.kind == EntityType::Org)
        .collect();
    assert_eq!(orgs.len(), 1, "{:?}", result.entities);
    assert_eq!(orgs[0].source, Source::Rule);
    assert!(result
        .entities
        .iter()
        .all(|e| !(e.kind == EntityType::Person && e.text == "ACME")));
}
