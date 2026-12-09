//! The command judge: any local AI CLI, asked the same question.
//!
//! Some machines have the judge as a command rather than a server — a
//! conversational local CLI that takes a prompt on stdin and answers on stdout.
//! `judge.command` names it:
//!
//! ```toml
//! [judge]
//! command = ["my-local-judge", "--one-shot"]
//! ```
//!
//! The contract is deliberately small: the candidate goes in on **stdin** as
//! the same prompt the HTTP judge sends, the verdict comes back on **stdout**
//! (a line starting `confirm`, `reject` or `ambiguous`, or a JSON object
//! holding one of them). stderr is ignored, so a chatty CLI does not confuse
//! the answer. Nothing is spawned with a shell: the argv is executed as given.
//!
//! Failures are ambiguous — a judge that crashed, timed out or answered
//! something else leaves the candidate masked and reported, never passed.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{parse_answer, prompt, Candidate, Judge, Verdict};

pub struct CommandJudge {
    argv: Vec<String>,
    timeout_seconds: f64,
}

impl CommandJudge {
    pub fn new(argv: Vec<String>, timeout_seconds: f64) -> Self {
        CommandJudge {
            argv,
            timeout_seconds,
        }
    }

    /// Run the command for one candidate. `None` on any failure.
    fn ask(&self, candidate: &Candidate<'_>) -> Option<String> {
        let (program, args) = self.argv.split_first()?;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        if let Some(mut stdin) = child.stdin.take() {
            // A judge that closes stdin early is answering from its own args;
            // a write error is not fatal on its own.
            let _ = stdin.write_all(prompt(candidate).as_bytes());
        }
        let deadline = Instant::now() + Duration::from_secs_f64(self.timeout_seconds.max(0.1));
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                // Timed out: kill it, so a judge that hangs cannot hold the
                // command hostage. The answer is ambiguous.
                Ok(None) | Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
        let output = child.wait_with_output().ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&output.stdout).to_string())
    }
}

impl Judge for CommandJudge {
    fn verdict(&self, candidate: &Candidate<'_>) -> Verdict {
        match self.ask(candidate) {
            Some(answer) => parse_answer(&answer),
            None => Verdict::Ambiguous,
        }
    }

    fn probe(&self, candidate: &Candidate<'_>) -> anyhow::Result<()> {
        match self.ask(candidate) {
            Some(_) => Ok(()),
            None => Err(anyhow::anyhow!(
                "{} did not answer (no exit 0 with output on stdout)",
                self.argv.join(" ")
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::judge::Claim;
    use crate::types::EntityType;

    // Every case below drives the judge through `sh`, so the helper only has a
    // user on Unix.
    #[cfg(unix)]
    fn candidate<'a>(text: &'a str) -> Candidate<'a> {
        Candidate {
            text,
            kind: EntityType::Person,
            claim: Claim::LexiconName,
            context: "",
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_command_answers_with_its_stdout() {
        let judge = CommandJudge::new(
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "cat >/dev/null; echo reject".to_string(),
            ],
            5.0,
        );
        assert_eq!(judge.verdict(&candidate("出口")), Verdict::Reject);
    }

    #[cfg(unix)]
    #[test]
    fn a_failing_command_is_ambiguous() {
        let judge = CommandJudge::new(
            vec!["sh".to_string(), "-c".to_string(), "exit 3".to_string()],
            5.0,
        );
        assert_eq!(judge.verdict(&candidate("山田")), Verdict::Ambiguous);
        let missing = CommandJudge::new(vec!["mask-no-such-judge".to_string()], 1.0);
        assert_eq!(missing.verdict(&candidate("山田")), Verdict::Ambiguous);
    }

    #[cfg(unix)]
    #[test]
    fn a_hanging_command_is_killed_and_ambiguous() {
        let judge = CommandJudge::new(
            vec!["sh".to_string(), "-c".to_string(), "sleep 30".to_string()],
            0.2,
        );
        let started = Instant::now();
        assert_eq!(judge.verdict(&candidate("山田")), Verdict::Ambiguous);
        assert!(started.elapsed() < Duration::from_secs(10), "must not wait");
    }
}
