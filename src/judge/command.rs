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
//!
//! The deadline governs the **whole** interaction, not only the wait loop:
//! spawning the child, writing the prompt to its stdin, the child's lifetime
//! and collecting its stdout all happen inside one `timeout_seconds` budget.
//! A judge that never reads stdin cannot block the write past the deadline
//! (the write runs on a helper thread), and the answer is collected on a
//! reader thread into a buffer capped at 64 KiB — a judge that streams more
//! is killed at once and the verdict is `ambiguous`, so a chatty or hostile
//! CLI can neither hang the run nor grow its memory without bound.

use std::io::{Read, Write};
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

    /// The most a judge answer may hold: one verdict word, not a document.
    /// A cap breach is treated as "did not answer" — the child is killed at
    /// once rather than buffered whole or waited out past the deadline.
    const MAX_ANSWER_BYTES: usize = 64 * 1024;

    /// Run the command for one candidate. `None` on any failure.
    ///
    /// One deadline governs the whole interaction: the prompt is written on a
    /// helper thread (a judge that never reads stdin must not block the parent
    /// past the deadline), the answer is collected on a reader thread into a
    /// capped buffer, and a single loop polls the child's exit, the answer
    /// channel and the clock together. A cap breach or the deadline kills the
    /// child immediately; every failure is `None`, which is `ambiguous`.
    fn ask(&self, candidate: &Candidate<'_>) -> Option<String> {
        let (program, args) = self.argv.split_first()?;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let deadline = Instant::now() + Duration::from_secs_f64(self.timeout_seconds.max(0.1));

        // The writer thread: a judge that closes stdin early is answering from
        // its own args; a write error is not fatal on its own. The thread is
        // detached: when the child is killed the pipe closes and the write
        // fails, ending it.
        let question = prompt(candidate).into_bytes();
        if let Some(mut stdin) = child.stdin.take() {
            std::thread::spawn(move || {
                let _ = stdin.write_all(&question);
            });
        }

        // The reader thread: stdout is collected into a capped buffer. `None`
        // on the channel means the cap was breached; a disconnected channel
        // with no message means the reader died, which also fails closed.
        let (answer_tx, answer_rx) = std::sync::mpsc::channel::<Option<String>>();
        if let Some(mut stdout) = child.stdout.take() {
            std::thread::spawn(move || {
                let mut buffer: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    match stdout.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buffer.extend_from_slice(&chunk[..n]);
                            if buffer.len() > Self::MAX_ANSWER_BYTES {
                                let _ = answer_tx.send(None);
                                return;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = answer_tx.send(Some(String::from_utf8_lossy(&buffer).to_string()));
            });
        }

        // One loop, one deadline: the child's exit, the answer's arrival and
        // the clock are polled together.
        let mut answer: Option<String> = None;
        let mut reader_gone = false;
        let status = loop {
            if answer.is_none() && !reader_gone {
                match answer_rx.try_recv() {
                    Ok(Some(text)) => answer = Some(text),
                    Ok(None) => {
                        // The answer cap was breached: refuse now rather than
                        // waiting out the deadline.
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => reader_gone = true,
                    Err(std::sync::mpsc::TryRecvError::Empty) => {}
                }
            }
            let exited = match child.try_wait() {
                Ok(Some(status)) => Some(status),
                Ok(None) => None,
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            };
            if let Some(status) = exited {
                if answer.is_some() || reader_gone {
                    break status;
                }
                // The child exited but its stdout has not drained yet: wait
                // for the reader, but not past the deadline.
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let answer = answer?;
        if !status.success() {
            return None;
        }
        Some(answer)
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

// Every case below drives the judge through `sh`, so the module only has a
// user on Unix — and the imports below are unused where it has none.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::judge::Claim;
    use crate::types::EntityType;

    fn candidate<'a>(text: &'a str) -> Candidate<'a> {
        Candidate {
            text,
            kind: EntityType::Person,
            claim: Claim::LexiconName,
            context: "",
        }
    }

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

    #[test]
    fn a_judge_that_never_reads_stdin_cannot_block_the_write_past_the_deadline() {
        // The prompt (over a pipe buffer, so the write blocks) goes to a judge
        // that sleeps without reading stdin: the single deadline must still
        // govern the stdin write, and the verdict must come back around the
        // timeout, not after the child's own sleep.
        let big = "あ".repeat(1024 * 1024);
        let prompt = Candidate {
            text: "山田",
            kind: EntityType::Person,
            claim: Claim::LexiconName,
            context: &big,
        };
        let judge = CommandJudge::new(
            vec!["sh".to_string(), "-c".to_string(), "sleep 30".to_string()],
            0.3,
        );
        let started = Instant::now();
        assert_eq!(judge.verdict(&prompt), Verdict::Ambiguous);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(10),
            "the deadline must cover the stdin write: {elapsed:?}"
        );
    }

    #[test]
    fn an_oversized_answer_is_refused_without_waiting_out_the_deadline() {
        // A judge that streams far more than the 64 KiB cap is killed as soon
        // as the cap is breached — long before its (generous) deadline.
        let judge = CommandJudge::new(
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "head -c 200000 /dev/zero | tr '\\0' 'a'; echo reject".to_string(),
            ],
            30.0,
        );
        let started = Instant::now();
        assert_eq!(judge.verdict(&candidate("山田")), Verdict::Ambiguous);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(10),
            "a cap breach must return fast, not wait out the deadline: {elapsed:?}"
        );
    }
}
