//! `mask structure` tests: the all-noun mode, driven through the binary.
//!
//! The mode is an opt-in feature, so both builds are pinned here — with it, the
//! masking contract (every noun masked, the predicate frame kept, nothing
//! written that could be restored); without it, the refusal to pretend the
//! command works.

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

/// The default build has no segmenter and says so instead of masking nothing
/// and looking successful.
#[cfg(not(feature = "structure"))]
#[test]
fn the_default_build_refuses_instead_of_pretending() {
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

#[cfg(feature = "structure")]
mod with_the_feature {
    use super::*;

    fn run(text: &str) -> (std::process::Output, String, String) {
        let output = binary()
            .args(["--no-color", "--config"])
            .arg(config())
            .args(["structure", text])
            .output()
            .expect("cannot run mask");
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        (output, stdout, stderr)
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
}
