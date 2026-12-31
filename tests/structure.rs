//! `mask structure` tests: the all-noun mode, driven through the binary.
//!
//! The mode is in the default build, so both builds are pinned here — with it
//! (the default), the masking contract (every noun masked, the predicate frame
//! kept, nothing written that could be restored); without it
//! (`--no-default-features`), the refusal to pretend the command works.

mod common;

use std::process::Command;

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mask"))
}

/// A config with no dictionary and no structurer: the tokenizer alone.
///
/// Every case gets its own file rather than the ambient config, so the suite
/// never reads the operator's — and the name is `structure.toml`, never
/// `mask.toml`, which a test has no business creating.
fn config() -> std::path::PathBuf {
    let dictionary = common::dict_file::<&str, &str>(&[]);
    common::config_file("structure.toml", &dictionary, "")
}

/// A `--no-default-features` build has no segmenter and says so instead of
/// masking nothing and looking successful.
#[cfg(not(feature = "structure"))]
#[test]
fn the_no_default_features_build_refuses_instead_of_pretending() {
    let output = binary()
        .args(["--no-color", "--config"])
        .arg(config())
        .args(["structure", "山田太郎さんに確認します。"])
        .output()
        .expect("cannot run mask");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        output.stdout.is_empty(),
        "nothing may be printed as a result"
    );
    assert!(stderr.contains("no structure mode"), "{stderr}");
}

/// A config whose dictionary carries registered terms (never the operator's).
#[cfg(feature = "structure")]
fn config_with(terms: &[(&str, &str)]) -> std::path::PathBuf {
    let dictionary = common::dict_file(terms);
    common::config_file("structure.toml", &dictionary, "")
}

#[cfg(feature = "structure")]
mod with_the_feature {
    use super::*;

    fn run_with(
        config_path: std::path::PathBuf,
        text: &str,
    ) -> (std::process::Output, String, String) {
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(config_path)
            .args(["structure", text])
            .output()
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        (output, stdout, stderr)
    }

    fn run(text: &str) -> (std::process::Output, String, String) {
        run_with(config(), text)
    }

    #[test]
    fn a_name_no_dictionary_knew_is_masked() {
        // 鰐淵 is not in the surname lexicon and is in no dictionary here: the
        // point of the mode is that it does not have to be.
        let (output, stdout, stderr) = run("先方の担当は鰐淵健太さんです。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("⟦人名"), "{stdout}");
        assert!(!stdout.contains("鰐淵"), "{stdout}");
        assert!(stdout.contains("さん"), "{stdout}");
        // Numbers-only report: the value appears in neither stream.
        assert!(stderr.contains("nouns          2"), "{stderr}");
        assert!(!stderr.contains("鰐淵"), "{stderr}");
    }

    #[test]
    fn the_kana_gate_masks_an_interjection_shaped_name() {
        // まあ is 感動詞, so the honourific anchor has nothing to hold onto;
        // the character-level kana gate masks the run instead.
        let (output, stdout, stderr) = run("まあちゃんが来た。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("⟦人名"), "{stdout}");
        assert!(!stdout.contains("まあ"), "{stdout}");
        assert!(stderr.contains("kana           masked"), "{stderr}");
    }

    /// Rule-family canaries: `(text, must disappear, must survive)`.
    ///
    /// One row per family — the honourific anchor, the kana gate, its grammar
    /// side, predicate stems, the honourific outside a masked name, the place
    /// suffix inside one, and numbers. Data, not code: adding a case needs no
    /// Rust.
    const CANARY: &[(&str, &[&str], &[&str])] = &[
        ("ののかちゃんが来た。", &["ののか"], &["が来た"]),
        ("まあちゃんが来た。", &["まあ"], &["来た"]),
        ("来たのか分からない。", &[], &["来たのか", "分からない"]),
        ("退院したので確認します。", &[], &["退院", "確認", "します"]),
        ("山田太郎さんに確認します。", &["山田太郎"], &["さん"]),
        ("東京都港区へ行く。", &["東京都港区"], &[]),
        ("3件の注文。", &["3"], &["の"]),
        // 漢字+かな混在名: the kana given name is tagged 動詞+助動詞 and used to
        // survive in plain text (issue #48).
        (
            "山田たろうさんが契約書を確認した。",
            &["山田", "たろう"],
            &["さん", "が契約書を確認した"],
        ),
        (
            "（山田たろうさん）を確認した。",
            &["たろう"],
            &["さん", "を確認した"],
        ),
    ];

    /// The output with every `⟦…⟧` token removed.
    ///
    /// A one-character canary value (`3`) otherwise "survives" as a digit in a
    /// pseudonym's random id (`⟦その他名詞nwdmmhy3⟧`), which is not the value
    /// leaking: the claim is about the text *outside* the tokens.
    fn without_tokens(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut depth = 0usize;
        for ch in text.chars() {
            match ch {
                '⟦' => depth += 1,
                '⟧' => depth = depth.saturating_sub(1),
                _ if depth == 0 => out.push(ch),
                _ => {}
            }
        }
        out
    }

    #[test]
    fn the_rule_families_hold() {
        for (text, must_mask, must_keep) in CANARY {
            let (output, stdout, stderr) = run(text);
            assert_eq!(output.status.code(), Some(0), "{text}: {stderr}");
            let outside = without_tokens(&stdout);
            for value in *must_mask {
                assert!(
                    !outside.contains(value),
                    "{text}: {value} survived: {stdout}"
                );
                assert!(!stderr.contains(value), "{text}: {value} in the report");
            }
            for value in *must_keep {
                assert!(
                    stdout.contains(value),
                    "{text}: {value} was masked: {stdout}"
                );
            }
        }
    }

    /// Issue #48: a kanji surname followed by a kana given name the tagger
    /// misparses as a verb must not leave the kana part in plain text — with
    /// an honourific, without one, at sentence edges and inside brackets.
    #[test]
    fn a_mixed_kanji_kana_name_leaves_no_kana_behind() {
        // "山田たろうさん。" (sentence-final) is a known unresolved case: at sentence
        // end さん splits into 助詞 さ + 助詞 ん, so the honorific anchor never fires.
        // Tracked in mask-fix-design.md; excluded here per PM decision.
        for text in [
            "山田たろうさんが契約書を確認した",
            "契約書を山田たろうさんが確認した。",
            "（山田たろうさん）を確認した。",
        ] {
            let (output, stdout, stderr) = run(text);
            assert_eq!(output.status.code(), Some(0), "{text}: {stderr}");
            let outside = without_tokens(&stdout);
            assert!(!outside.contains("たろう"), "{text}: {stdout}");
            assert!(!outside.contains("山田"), "{text}: {stdout}");
            assert!(stdout.contains("⟦人名"), "{text}: {stdout}");
            assert!(!stderr.contains("たろう"), "{text}: {stderr}");
            assert!(!stderr.contains("山田"), "{text}: {stderr}");
        }
    }

    /// Negative pin: the absorption must not eat a particle after the name, and
    /// the honourific itself stays outside the token (as pinned).
    #[test]
    fn particles_and_honorifics_after_a_name_are_not_absorbed() {
        let (output, stdout, stderr) = run("山田が来た。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("が来た。"), "{stdout}");
        let (output, stdout, stderr) = run("山田たろうさんに確認します。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        let outside = without_tokens(&stdout);
        assert!(outside.contains("さんに確認します。"), "{stdout}");
        assert!(!outside.contains("たろう"), "{stdout}");
    }

    #[test]
    fn a_kana_name_is_masked_without_a_structurer() {
        // ののかちゃん: every token is a kept class, and the honourific anchor
        // folds the run. No union layer, no dictionary.
        let (output, stdout, stderr) = run("ののかちゃんが来た。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("⟦人名"), "{stdout}");
        assert!(!stdout.contains("ののか"), "{stdout}");
    }

    #[test]
    fn kana_names_that_look_like_grammar_are_masked_whole() {
        // Guarantee pin, fail-closed: つる = つ+る, くに = く+に, てる = て+る would
        // pass the kana gate if the verb endings were ever added to the keep
        // list, and ゆきの ends in the particle の — a trailing-particle trim
        // would leave it visible. Both changes were rejected: zero misses first.
        // Every one of these names must disappear whole, with no structurer.
        for name in ["つる", "つぐ", "くに", "てる", "ゆきの", "まさる"] {
            let (output, stdout, stderr) = run(&format!("{name}。"));
            assert_eq!(output.status.code(), Some(0), "{name}: {stderr}");
            assert!(stdout.contains('⟦'), "{name}: {stdout}");
            assert!(!stdout.contains(name), "{name} survived: {stdout}");
            assert!(!stderr.contains(name), "{name} in the report: {stderr}");
        }
    }

    #[test]
    fn a_registered_term_is_masked_though_the_tokens_are_kept() {
        // 退院 is a サ変接続 stem: the tokenizer keeps it as part of the
        // predicate frame. Registered, it is masked anyway — the dictionary is
        // an exact rule and outranks every keep decision of the mode.
        let (output, stdout, stderr) = run_with(config_with(&[("退院", "person")]), "退院した。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("⟦人名"), "{stdout}");
        assert!(!stdout.contains("退院"), "{stdout}");
        // Numbers-only report: the term appears in neither stream.
        assert!(!stderr.contains("退院"), "{stderr}");
    }

    #[test]
    fn a_registered_kana_name_is_masked_without_a_structurer() {
        // ののかちゃん は tokenizer だけでは生き残る（このモードの既知の盲点）。
        // 登録があれば和集合レイヤなしでも消える — 保証の順序
        //（登録 → 検出）の実証。
        let (output, stdout, stderr) = run_with(
            config_with(&[("ののかちゃん", "person")]),
            "ののかちゃんが来た",
        );
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("⟦人名"), "{stdout}");
        assert!(!stdout.contains("ののか"), "{stdout}");
        assert!(!stderr.contains("ののか"), "{stderr}");
    }

    #[test]
    fn the_predicate_frame_survives() {
        let (output, stdout, stderr) = run("退院したので、その件を確認します。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        for kept in ["退院", "その", "確認", "します"] {
            assert!(stdout.contains(kept), "{kept} was masked: {stdout}");
        }
    }

    #[test]
    fn a_place_name_keeps_its_suffix() {
        let (output, stdout, stderr) = run("東京都港区の取引先に連絡した。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("⟦場所"), "{stdout}");
        // The suffix is part of the name, not a dangling `⟦場所…⟧都`.
        assert!(!stdout.contains('都'), "{stdout}");
        assert!(!stdout.contains('区'), "{stdout}");
    }

    #[test]
    fn nothing_is_written_and_nothing_can_be_restored() {
        let work = common::temp_dir("structure-cwd");
        let config_home = common::temp_dir("structure-xdg");
        let output = binary()
            .current_dir(&work)
            .env("XDG_CONFIG_HOME", &config_home)
            .args(["--no-color", "--config"])
            .arg(config())
            .args(["structure", "山田太郎さんに確認します。"])
            .output()
            .expect("cannot run mask");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stderr.contains("one-way"), "{stderr}");

        // No output file, and no vault: the table dies with the process.
        assert!(
            std::fs::read_dir(&work).expect("work dir").next().is_none(),
            "structure mode wrote a file"
        );
        assert!(
            !config_home.join("mask").join("vault").exists(),
            "structure mode opened a vault"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_structurer_that_does_not_answer_refuses_the_run() {
        // A configured union layer that silently disappears is the one failure
        // this mode will not have: no answer means no output.
        let dictionary = common::dict_file::<&str, &str>(&[]);
        let config = common::config_file(
            "structure-silent.toml",
            &dictionary,
            "\n[structure]\ncommand = [\"sh\", \"-c\", \"exit 1\"]\n",
        );
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(&config)
            .args(["structure", "山田太郎さんに確認します。"])
            .output()
            .expect("cannot run mask");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(output.stdout.is_empty(), "{stderr}");
        assert!(stderr.contains("did not answer"), "{stderr}");
        assert!(!stderr.contains("山田太郎"), "{stderr}");
    }

    #[test]
    fn document_brackets_do_not_blind_the_kana_gate() {
        // The run-4 finding structure-document-brackets-blind-kana-gate: the
        // gates re-derived their token regions from the text, so a document
        // that wrapped a kana name in its own ⟦…⟧ exempted that name —
        // '⟦ひかる⟧' printed the name verbatim with exit 0 and a clean
        // report. The regions now come from the run's own tracking, so
        // document-supplied brackets exempt nothing and the kana gate masks
        // the name inside them.
        for (text, name) in [("⟦ひかる⟧", "ひかる"), ("⟦まあ⟧、そう", "まあ")]
        {
            let (output, stdout, stderr) = run(text);
            assert_eq!(output.status.code(), Some(0), "{text}: {stderr}");
            assert!(!stdout.contains(name), "{text}: {stdout}");
            assert!(stderr.contains("kana           masked"), "{text}: {stderr}");
        }
        // The unbracketed controls behave as they always did.
        let (output, stdout, stderr) = run("ひかる");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(!stdout.contains("ひかる"), "{stdout}");
    }

    #[test]
    fn a_one_character_bound_value_that_survives_refuses_the_run() {
        // The run-4 finding structure-value-gate-skips-single-character-spans:
        // '案案' masked the first 案 (binding the one-character value 案) and
        // left the second standing in a kept class — '⟦その他名詞…⟧案' with
        // exit 0 and no gate line — because the value gate's MIN_VALUE_LEN
        // floor never searched for one-character values. Structure mode now
        // scans with a floor of 1 over the text outside its own tokens, so
        // the survival refuses the whole output.
        let (output, stdout, stderr) = run("案案");
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stdout.is_empty(), "nothing may be printed: {stdout}");
        assert!(
            stderr.contains("[output gate] refusing to write"),
            "{stderr}"
        );
        // The report carries line numbers and hashes, never the value.
        assert!(!stderr.contains('案'), "{stderr}");

        // The control: the same character alone is fully masked, and the run
        // succeeds — one-character nouns are legitimate bindings in this mode.
        let (output, stdout, stderr) = run("案");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(!stdout.contains('案'), "{stdout}");
        assert!(stdout.contains('⟦'), "{stdout}");
    }
}

/// The union layer, driven through the real CLI and a real child process.
///
/// The tokenizer is deterministic and therefore blind in a fixed way: a
/// compound built only from kept classes (`契約書` = サ変接続 + 接尾) is
/// invisible to it. `[structure] command` is the second opinion, and these
/// cases pin what the union does with it — a masked span, a counted
/// disagreement, and an answer that can add coverage but never remove it.
#[cfg(all(feature = "structure", unix))]
mod union_layer {
    use super::*;
    use std::path::{Path, PathBuf};

    /// A structurer that answers for a text it was actually given: it reads
    /// stdin, so a run that does not pipe the text gets `[]` back rather than a
    /// canned hit.
    const ANSWERS_CONTRACT: &str = r#"#!/bin/sh
text=$(cat)
case "$text" in
  *契約書*) printf '{"nouns":[{"surface":"契約書","label":"その他名詞"}]}\n' ;;
  *) printf '{"nouns":[]}\n' ;;
esac
"#;

    fn structurer(name: &str, body: &str) -> PathBuf {
        let path = common::temp_dir("structure-union").join(name);
        std::fs::write(&path, body).expect("cannot write the structurer");
        path
    }

    fn config_for(script: &Path) -> PathBuf {
        let dictionary = common::dict_file::<&str, &str>(&[]);
        let command = format!(
            "\n[structure]\ncommand = [\"sh\", {:?}]\n",
            script.display().to_string()
        );
        common::config_file("structure-union.toml", &dictionary, &command)
    }

    fn run_with(script: &Path, text: &str) -> (std::process::Output, String, String) {
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(config_for(script))
            .args(["structure", text])
            .output()
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        (output, stdout, stderr)
    }

    /// A config whose `[structure]` block carries an extra key, e.g.
    /// `verify_pass = true`.
    fn config_with_key(script: &Path, key: &str) -> PathBuf {
        let dictionary = common::dict_file::<&str, &str>(&[]);
        let command = format!(
            "\n[structure]\ncommand = [\"sh\", {:?}]\n{key}\n",
            script.display().to_string()
        );
        common::config_file("structure-union-key.toml", &dictionary, &command)
    }

    #[test]
    fn the_verification_pass_unions_what_the_first_pass_missed() {
        // Answers only when asked to re-read ("already listed"): the first
        // pass misses the name, the second adds it, and the union keeps both.
        let script = structurer(
            "verify.sh",
            "#!/bin/sh\ntext=$(cat)\ncase \"$text\" in\n  *\"already listed\"*) printf '{\"nouns\":[{\"surface\":\"ののか\",\"label\":\"人名\"}]}\\n' ;;\n  *) printf '{\"nouns\":[]}\\n' ;;\nesac\n",
        );
        // Without the second pass: the name survives (の+の+か is grammar too).
        let (output, stdout, stderr) = run_with(&script, "ののかが確認した。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("ののか"), "{stdout}");
        // With it: the second answer is unioned in, never substituted.
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(config_with_key(&script, "verify_pass = true"))
            .args(["structure", "ののかが確認した。"])
            .output()
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(!stdout.contains("ののか"), "{stdout}");
    }

    #[test]
    fn calibrate_reports_numbers_only() {
        let script = structurer("calibrate.sh", ANSWERS_CONTRACT);
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(config_for(&script))
            .args(["structure", "--calibrate"])
            .output()
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.is_empty(), "calibration writes nothing to stdout");
        assert!(stderr.contains("calibrate      cases 5"), "{stderr}");
        assert!(stderr.contains("missed 5"), "{stderr}");
        // No values, and no dictionary contents: the numbers are the report.
        for value in ["ののか", "なのか", "ここな", "ことは", "そのか"] {
            assert!(!stderr.contains(value), "{value} leaked into the report");
        }
    }

    #[test]
    fn calibrate_with_no_structurer_says_so() {
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(config())
            .args(["structure", "--calibrate"])
            .output()
            .expect("cannot run mask");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stderr.contains("tokenizer only"), "{stderr}");
    }

    #[test]
    fn the_union_masks_a_compound_the_tokenizer_kept() {
        let script = structurer("contract.sh", ANSWERS_CONTRACT);
        let (output, stdout, stderr) = run_with(&script, "契約書を確認した。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("⟦その他名詞"), "{stdout}");
        assert!(!stdout.contains("契約書"), "{stdout}");
        // The frame the analysis needs is still there.
        assert!(stdout.contains("確認"), "{stdout}");
        // Counted, not hidden: one span the tokenizer missed, none it lost.
        assert!(
            stderr.contains("union          tokenizer 0, model 1, new 1, missed_by_model 0"),
            "{stderr}"
        );
        assert!(!stderr.contains("契約書"), "{stderr}");
    }

    #[test]
    fn the_structurer_is_given_the_text_on_stdin() {
        // Same script, a text it does not answer for: a run that failed to pipe
        // the text would still look identical here, so the negative direction
        // is what proves the pipe.
        let script = structurer("contract.sh", ANSWERS_CONTRACT);
        let (output, stdout, stderr) = run_with(&script, "在庫を確認した。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(!stdout.contains('⟦'), "{stdout}");
        assert!(
            stderr.contains("union          tokenizer 0, model 0, new 0, missed_by_model 0"),
            "{stderr}"
        );
    }

    #[test]
    fn an_unknown_label_masks_as_a_plain_noun() {
        // The label list is closed. A structurer that invents one can add
        // coverage, never remove it — the answer lands on the fallback.
        let script = structurer(
            "invents-a-label.sh",
            "#!/bin/sh\ncat >/dev/null\nprintf '{\"nouns\":[{\"surface\":\"契約書\",\"label\":\"謎分類\"}]}\\n'\n",
        );
        let (output, stdout, stderr) = run_with(&script, "契約書を確認した。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("⟦その他名詞"), "{stdout}");
        assert!(!stdout.contains("契約書"), "{stdout}");
        assert!(!stdout.contains("謎分類"), "{stdout}");
    }

    #[test]
    fn a_label_that_equals_a_bound_value_refuses_the_run() {
        // The run-4 finding structure-token-label-reproduces-value-and-gate-excuses-it:
        // with types=["ABC"] and a structurer labeling 確認 as ABC, the document
        // 'ABC、確認' produced '⟦組織…⟧、⟦ABCyrpfs78t⟧' — the bound value ABC
        // verbatim inside the second token, exit 0 — because the value gate's
        // whole-word rule excused a value flanked by the suffix's word
        // characters. A label that normalizes to a value this run bound now
        // refuses the output instead of printing it.
        let script = structurer(
            "label-collision.sh",
            r#"#!/bin/sh
text=$(cat)
case "$text" in
  *確認*) printf '{"nouns":[{"surface":"確認","label":"ABC"}]}\n' ;;
  *) printf '{"nouns":[]}\n' ;;
esac
"#,
        );
        let dictionary = common::dict_file::<&str, &str>(&[]);
        let extra = format!(
            "\n[structure]\ncommand = [\"sh\", {:?}]\ntypes = [\"ABC\"]\n",
            script.display().to_string()
        );
        let config = common::config_file("structure-label.toml", &dictionary, &extra);
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(&config)
            .args(["structure", "ABC、確認"])
            .output()
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stdout.is_empty(), "nothing may be printed: {stdout}");
        assert!(
            stderr.contains("[output gate] refusing to write"),
            "{stderr}"
        );
        // The report carries line numbers and hashes, never the value.
        assert!(!stderr.contains("ABC"), "{stderr}");
    }

    #[test]
    fn the_tokenizer_names_a_span_the_model_also_claims() {
        // Overlapping spans merge into one hull, and the deterministic layer
        // names it: the model may not relabel what the tokenizer settled.
        let script = structurer(
            "claims-a-surname.sh",
            "#!/bin/sh\ncat >/dev/null\nprintf '{\"nouns\":[{\"surface\":\"山田\",\"label\":\"場所\"}]}\\n'\n",
        );
        let (output, stdout, stderr) = run_with(&script, "山田太郎さんに確認します。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("⟦人名"), "{stdout}");
        assert!(!stdout.contains("⟦場所"), "{stdout}");
        assert!(!stdout.contains("山田"), "{stdout}");
        assert!(
            stderr.contains("union          tokenizer 1, model 1, new 0, missed_by_model 0"),
            "{stderr}"
        );
    }

    #[test]
    fn a_structurer_that_never_reads_stdin_is_stopped_at_the_deadline() {
        // The run-4 finding structure-structurer-timeout-does-not-cover-stdin-write:
        // the question was written with a blocking write_all before the deadline
        // existed, so a structurer that never reads stdin blocked the parent
        // past its configured timeout once the question exceeded the pipe
        // capacity (~64 KiB) — the run hung until something outside killed it.
        // The write now happens on a helper thread inside the one deadline.
        let dictionary = common::dict_file::<&str, &str>(&[]);
        let extra = "\n[structure]\ncommand = [\"sleep\", \"30\"]\ntimeout_seconds = 0.5\n";
        let config = common::config_file("structure-blocking-write.toml", &dictionary, extra);
        // 30_000 あ = 90_000 bytes: over the pipe capacity, under the argv cap.
        let text = "あ".repeat(30_000);
        let started = std::time::Instant::now();
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(&config)
            .args(["structure", &text])
            .output()
            .expect("cannot run mask");
        let elapsed = started.elapsed();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("did not answer"), "{stderr}");
        // Two asks at 0.5s each plus overhead: the run must not hang on the
        // write (it used to block until something outside killed it).
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "the write outlived the deadline: {elapsed:?}"
        );
    }

    #[test]
    fn a_grandchild_holding_the_pipe_cannot_extend_the_run() {
        // The run-4 finding structure-structurer-output-collection-unbounded:
        // the answer was collected with wait_with_output after the deadline
        // loop, reading the pipe to EOF with no bound in time or bytes — a
        // grandchild holding the pipe open kept the run alive seconds past its
        // own timeout, and the answer was accepted anyway. The read now happens
        // on a capped helper thread inside the same deadline.
        let script = structurer(
            "pipe-holder.sh",
            r#"#!/bin/sh
( sleep 6 ) &
printf '{"nouns":[]}\n'
exit 0
"#,
        );
        let config = config_with_key(&script, "timeout_seconds = 0.5");
        let started = std::time::Instant::now();
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(&config)
            .args(["structure", "山田太郎です"])
            .output()
            .expect("cannot run mask");
        let elapsed = started.elapsed();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("did not answer"), "{stderr}");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "the held pipe outlived the deadline: {elapsed:?}"
        );
    }

    #[test]
    fn a_structurer_streaming_past_the_answer_cap_is_refused() {
        // The other half of structure-structurer-output-collection-unbounded: a
        // grandchild streaming into the held pipe was buffered whole (404 MB
        // peak RSS in the finding's reproduction). The answer is capped, and a
        // breach refuses at once instead of costing the full timeout.
        let script = structurer(
            "streamer.sh",
            r#"#!/bin/sh
cat >/dev/null
head -c 1000000 /dev/zero | tr '\0' 'a'
printf '{"nouns":[]}\n'
"#,
        );
        let config = config_with_key(&script, "timeout_seconds = 10.0");
        let started = std::time::Instant::now();
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(&config)
            .args(["structure", "山田太郎です"])
            .output()
            .expect("cannot run mask");
        let elapsed = started.elapsed();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains("did not answer"), "{stderr}");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "the cap breach waited out the timeout: {elapsed:?}"
        );
    }
}

/// The dictionary's keep direction, through the binary: an operator's `keep`
/// is subtracted from every layer, and the gates stop refusing it.
#[cfg(feature = "structure")]
mod keep_layer {
    use super::*;
    use std::path::PathBuf;

    fn run_config(config: PathBuf, text: &str) -> (std::process::Output, String, String) {
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(config)
            .args(["structure", text])
            .output()
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        (output, stdout, stderr)
    }

    #[test]
    fn a_kept_noun_survives_the_all_noun_mode() {
        // The mode masks *every* noun, which is why it needs an exit: a term the
        // operator registered as harmless must not be refused either — the gate
        // re-reads its own output and would otherwise mask the keep away, or
        // refuse a text the operator made quieter on purpose.
        let (output, stdout, stderr) = run_config(
            config_with(&[("社員", "keep")]),
            "山田太郎さんと社員の確認。",
        );
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("⟦人名"), "{stdout}");
        assert!(!stdout.contains("山田"), "{stdout}");
        assert!(stdout.contains("社員"), "the kept noun stays: {stdout}");
        assert!(!stderr.contains("[noun gate]"), "{stderr}");
        assert!(!stderr.contains("[kana gate]"), "{stderr}");
    }

    #[test]
    fn the_union_layer_cannot_unmask_what_the_operator_kept() {
        // A model that proposes the kept term as a noun adds nothing: the keep
        // is subtracted after the union, so both layers obey one decision.
        let script = common::temp_dir("structure-keep").join("proposes-kept-noun.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\ncat >/dev/null\nprintf '{\"nouns\":[{\"surface\":\"社員\",\"label\":\"人名\"}]}\\n'\n",
        )
        .expect("cannot write the structurer");
        let dictionary = common::dict_file(&[("社員", "keep")]);
        let config = common::config_file(
            "structure-keep.toml",
            &dictionary,
            &format!(
                "\n[structure]\ncommand = [\"sh\", {:?}]\n",
                script.display().to_string()
            ),
        );
        let (output, stdout, stderr) = run_config(config, "社員の確認。");
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("社員"), "{stdout}");
        assert!(!stdout.contains('⟦'), "{stdout}");
    }

    #[test]
    fn a_partially_kept_name_is_still_masked() {
        // Fail-closed: the keep covers 山田, the tokenizer settled 山田太郎.
        let (output, stdout, stderr) = run_config(
            config_with(&[("山田", "keep")]),
            "山田太郎さんに確認します。",
        );
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        assert!(stdout.contains("⟦人名"), "{stdout}");
        assert!(!stdout.contains("山田"), "{stdout}");
    }
}
