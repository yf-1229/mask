//! Judge answer parsing: the untrusted judge stdout must never invert a verdict.
//!
//! Regression tests for the run-4 finding
//! `judge-answer-parser-prose-position-inverts-verdict`: three answer shapes
//! that used to read `Reject` from a position that claims nothing — the
//! post-separator word of a line whose label names no verdict, a quoted or
//! bulleted line whose marker was stripped, the first ASCII run mid-line —
//! before the line naming the actual verdict. `Reject` drops the span, so the
//! real value was printed unmasked with exit 0.
//!
//! The shapes are driven through the real command judge (a synthetic `sh`
//! script, so the path under test is judge stdout → `parse_answer`) and through
//! the real binary (`mask check`) with a synthetic config in a temporary
//! directory. No operator config, dictionary, vault or document is read: the
//! config is passed explicitly, the `MASK_*` environment overrides are
//! scrubbed, HOME/XDG_CONFIG_HOME point at the scratch directory, and the
//! working directory is the scratch directory too.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mask::judge::command::CommandJudge;
use mask::judge::{parse_answer, Candidate, Claim, Judge, Verdict};
use mask::types::EntityType;

/// The candidate the finding reproduced with: a lexicon surname in a
/// name-shaped context.
fn candidate(text: &str) -> Candidate<'_> {
    Candidate {
        text,
        kind: EntityType::Person,
        claim: Claim::LexiconName,
        context: "",
    }
}

/// A judge script that throws the prompt away and answers with the contents of
/// the file named in `$1`, so no shell quoting can distort the shape under
/// test. Returns the script path and the answer file path.
fn judge_script(dir: &Path, name: &str, answer: &str) -> (PathBuf, PathBuf) {
    let answer_file = dir.join(format!("{name}.answer"));
    std::fs::write(&answer_file, answer).expect("cannot write the judge answer");
    let script = dir.join(format!("{name}.sh"));
    std::fs::write(&script, "#!/bin/sh\ncat >/dev/null\ncat \"$1\"\n")
        .expect("cannot write the judge script");
    (script, answer_file)
}

/// A command judge whose stdout is exactly `answer`.
fn judge_answering(dir: &Path, name: &str, answer: &str) -> CommandJudge {
    let (script, answer_file) = judge_script(dir, name, answer);
    CommandJudge::new(
        vec![
            "sh".to_string(),
            script.display().to_string(),
            answer_file.display().to_string(),
        ],
        5.0,
    )
}

#[test]
fn no_prose_shape_ever_reads_reject() {
    // Every shape that mentions "reject" outside a position claiming the
    // verdict must not come back Reject: Reject drops the span and leaves the
    // value unmasked. (A line that *opens* with the word is a claiming
    // position by contract and is deliberately not in this list.)
    let shapes = [
        "Note: \"reject\" here is a verb, not a verdict. Verdict: confirm",
        "Note: reject",
        "> reject\nVerdict: confirm",
        "- reject\nVerdict: confirm",
        "> reject\nThe span looks like a family name. Verdict: confirm",
        "これはrejectではありません\nVerdict: confirm",
        "the word reject appears in the document\nVerdict: confirm",
        "I would not reject it.",
        "my verdict: reject",
        "The answer: reject",
        "> Verdict: reject",
    ];
    for shape in shapes {
        assert_ne!(
            parse_answer(shape),
            Verdict::Reject,
            "shape read as Reject: {shape:?}"
        );
    }
}

#[test]
fn the_command_judge_never_reads_a_verdict_out_of_prose() {
    // The same shapes through the real propagation path: the judge CLI's
    // stdout handed to parse_answer (src/judge/command.rs).
    let dir = common::temp_dir("judge-shapes");
    let cases: &[(&str, &str, Verdict)] = &[
        (
            "shape-a",
            "Note: \"reject\" here is a verb, not a verdict. Verdict: confirm",
            Verdict::Ambiguous,
        ),
        (
            "shape-b",
            "> reject\nThe span looks like a family name. Verdict: confirm",
            Verdict::Ambiguous,
        ),
        (
            "shape-c",
            "これはrejectではありません\nVerdict: confirm",
            Verdict::Confirm,
        ),
        ("control-confirm", "Verdict: confirm", Verdict::Confirm),
        (
            "control-prose",
            "I would not reject it.",
            Verdict::Ambiguous,
        ),
        ("control-reject", "reject", Verdict::Reject),
    ];
    for (name, answer, expected) in cases {
        let judge = judge_answering(&dir, name, answer);
        assert_eq!(
            judge.verdict(&candidate("出口")),
            *expected,
            "answer {answer:?}"
        );
    }
}

/// The `MASK_*` overrides outrank the config file, so the child must not
/// inherit any of them: the judge under test is the one the synthetic config
/// names, and no operator setting can leak into the run.
const MASK_ENV_OVERRIDES: &[&str] = &[
    "MASK_CONFIG",
    "MASK_USE_NER",
    "MASK_DICTIONARY",
    "MASK_SESSION_CAPACITY",
    "MASK_OCR_MODELS",
    "MASK_STRUCTURE_COMMAND",
    "MASK_STRUCTURE_TIMEOUT_SECONDS",
    "MASK_JUDGE_ENDPOINT",
    "MASK_JUDGE_MODEL",
    "MASK_JUDGE_COMMAND",
    "MASK_JUDGE_TIMEOUT_SECONDS",
    "MASK_JUDGE_CONTEXT_CHARS",
    "MASK_JUDGE_ALLOW_REMOTE",
];

/// A synthetic config whose judge answers `answer`, written into `dir`.
fn synthetic_judge_config(dir: &Path, name: &str, answer: &str) -> PathBuf {
    let (script, answer_file) = judge_script(dir, name, answer);
    let config = dir.join(format!("{name}.toml"));
    let toml = format!(
        "[mask]\nuse_ner = true\n\n[judge]\ncommand = [\"sh\", {:?}, {:?}]\ntimeout_seconds = 5\n",
        script.display().to_string(),
        answer_file.display().to_string()
    );
    std::fs::write(&config, toml).expect("cannot write the synthetic config");
    config
}

fn run_check(dir: &Path, config: &Path, text: &str) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mask"));
    command
        .current_dir(dir)
        .arg("--config")
        .arg(config)
        .args(["--no-color", "--yes", "check", text])
        .stdin(Stdio::null())
        // No operator config can be read: HOME and XDG_CONFIG_HOME point at
        // the scratch directory, which holds nothing but the synthetic files.
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir);
    for var in MASK_ENV_OVERRIDES {
        command.env_remove(var);
    }
    command.output().expect("cannot run mask")
}

#[test]
fn check_never_prints_the_raw_value_for_a_prose_shaped_answer() {
    // End-to-end, as the finding reproduced it: `mask check` over a text whose
    // lexicon-surname candidate goes to the synthetic judge. The raw value must
    // never reach stdout unless the judge's claiming positions really say
    // reject.
    let dir = common::temp_dir("judge-e2e");
    let text = "出口さんに確認した。";
    let cases: &[(&str, &str, &str, bool)] = &[
        // (name, answer, expected judge stats on stderr, raw value may print)
        (
            "shape-a",
            "Note: \"reject\" here is a verb, not a verdict. Verdict: confirm",
            "ambiguous=1",
            false,
        ),
        (
            "shape-b",
            "> reject\nThe span looks like a family name. Verdict: confirm",
            "ambiguous=1",
            false,
        ),
        (
            "shape-c",
            "これはrejectではありません\nVerdict: confirm",
            "confirm=1",
            false,
        ),
        ("control-confirm", "Verdict: confirm", "confirm=1", false),
        (
            "control-prose",
            "I would not reject it.",
            "ambiguous=1",
            false,
        ),
        // A real reject still passes the span through: the hardening must not
        // turn into "everything masks".
        ("control-reject", "reject", "reject=1", true),
    ];
    for (name, answer, stats, raw_may_print) in cases {
        let config = synthetic_judge_config(&dir, name, answer);
        let output = run_check(&dir, &config, text);
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(
            output.status.success(),
            "{name}: exit {:?}; stderr={stderr:?}",
            output.status.code()
        );
        assert!(
            stderr.contains(stats),
            "{name}: expected judge stats {stats:?} on stderr; stderr={stderr:?}"
        );
        if *raw_may_print {
            assert!(
                stdout.contains("出口"),
                "{name}: a real reject still passes the span through; stdout={stdout:?}"
            );
        } else {
            assert!(
                !stdout.contains("出口"),
                "{name}: the raw value reached stdout; stdout={stdout:?} stderr={stderr:?}"
            );
            assert!(
                stdout.contains('⟦'),
                "{name}: the candidate should have been masked; stdout={stdout:?}"
            );
        }
    }
}
