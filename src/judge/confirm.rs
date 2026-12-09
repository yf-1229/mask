//! The human's confirmation: the last word on an ambiguous candidate.
//!
//! This is the one place mask prints a value, and it is deliberate. The value is
//! already in the text the operator is holding; what they do not have is a
//! *decision* to make about it, and four answers cover it:
//!
//! ```text
//! [y] mask        keep a pseudonym (the fail-closed answer)
//! [n] skip        leave the text as it is
//! [a] always      mask this value for the rest of the run, without asking
//! [d] dictionary  register the term, then mask it (same validation as
//!                 `mask dict add`)
//! ```
//!
//! Without a terminal — a pipe, CI, a redirect, `--yes` — nothing is asked:
//! ambiguous candidates are masked and counted. That is the same direction the
//! rest of the tool fails in, and the reason a script never silently passes a
//! name it could not rule out.

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;

use crate::detect::dictionary::append_or_update;

use super::Candidate;

/// What the human chose for one candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Mask,
    Skip,
    AlwaysMask,
    AddToDictionary,
}

/// Something that can put a candidate to the operator.
pub trait Confirmer: Send + Sync {
    /// Is there a terminal to ask on? A `false` here is not an error: the
    /// caller masks the candidate and says so in the report.
    fn available(&self) -> bool;

    /// Ask once. Never blocks on anything but a human's answer.
    fn ask(&self, candidate: &Candidate<'_>) -> Decision;
}

/// Asks on the controlling terminal, so a piped run never eats the prompt.
pub struct TerminalConfirmer {
    /// Where `[d]` registers the term: `[mask].dictionary`, else the working
    /// directory's `dictionary.tsv` (the same rule `mask dict add` uses).
    dictionary: Option<PathBuf>,
}

impl TerminalConfirmer {
    pub fn new(dictionary: Option<PathBuf>) -> Self {
        TerminalConfirmer { dictionary }
    }

    /// Register the term and report what happened. `[d]` is "and mask it": the
    /// registration settles later runs, this run is already decided.
    ///
    /// With no `[mask].dictionary` configured, `./dictionary.tsv` is not the file
    /// any later run reads — the loader would see an empty dictionary — so `[d]`
    /// says so instead of writing a file that is never consulted. The candidate
    /// is still masked (the fail-closed answer); only the claim is honest.
    fn register(&self, candidate: &Candidate<'_>) {
        let Some(path) = self.dictionary.clone() else {
            eprintln!(
                "  not registered: no dictionary is configured ([mask].dictionary), so a \
                 dictionary.tsv in the working directory would never be read. Add the term \
                 with `mask dict add --file <path>`, or set [mask].dictionary"
            );
            return;
        };
        let outcome = append_or_update(&path, candidate.text, candidate.kind);
        let message = match outcome {
            Ok(outcome) => format!("registered ({outcome:?}) in {}", path.display()),
            Err(error) => format!("could not register in {}: {error}", path.display()),
        };
        // stderr: stdout may be the masked text of a pipe.
        eprintln!("  {message}");
    }
}

impl Confirmer for TerminalConfirmer {
    fn available(&self) -> bool {
        // The answer is read from `/dev/tty`, so a prompt is possible whenever
        // this process has a controlling terminal — including one it inherited
        // from a shell that piped its input (`cargo test`, a script run from a
        // terminal). Asking there is not a question, it is a hang: nobody is
        // reading the terminal, and the prompt would print a real value onto a
        // screen its owner is not looking at. So ask only when our own stdin or
        // stdout is that terminal; everything else takes the fail-closed
        // default, which is masking and counting the candidate.
        terminal_ready() && (std::io::stdin().is_terminal() || std::io::stdout().is_terminal())
    }

    fn ask(&self, candidate: &Candidate<'_>) -> Decision {
        let Some(mut tty) = open_terminal() else {
            return Decision::Mask;
        };
        for _ in 0..3 {
            let _ = write!(
                tty,
                "\n  value      {}\n  as         {}\n  context    {}\n  \
                 [y] mask  [n] skip  [a] always mask  [d] register in dictionary > ",
                crate::terminal::escape(candidate.text),
                candidate.claim.as_str(),
                crate::terminal::escape(candidate.context.trim())
            );
            if tty.flush().is_err() {
                return Decision::Mask;
            }
            let mut line = String::new();
            if std::io::BufReader::new(&tty).read_line(&mut line).is_err() {
                return Decision::Mask;
            }
            match line.trim().chars().next().map(|c| c.to_ascii_lowercase()) {
                Some('y') | Some('m') | None => return Decision::Mask,
                Some('n') | Some('s') => return Decision::Skip,
                Some('a') => return Decision::AlwaysMask,
                Some('d') => {
                    self.register(candidate);
                    return Decision::AddToDictionary;
                }
                Some(_) => {
                    let _ = writeln!(tty, "  answer y, n, a or d");
                }
            }
        }
        // Three unreadable answers are not a decision: mask it.
        Decision::Mask
    }
}

/// `--yes` / `--no-interactive`: confirm every ambiguous candidate by masking it.
///
/// A distinct type rather than "no confirmer", so the report can say the human
/// asked for it and the code never accidentally reads a prompt from a pipeline.
pub struct NonInteractive;

impl Confirmer for NonInteractive {
    fn available(&self) -> bool {
        false
    }

    fn ask(&self, _candidate: &Candidate<'_>) -> Decision {
        Decision::Mask
    }
}

#[cfg(unix)]
fn open_terminal() -> Option<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()
}

#[cfg(not(unix))]
fn open_terminal() -> Option<std::fs::File> {
    // No portable confirmation prompt: a piped stdin would take the answer from
    // the data being masked. The caller masks and reports instead.
    None
}

#[cfg(unix)]
fn terminal_ready() -> bool {
    open_terminal().is_some()
}

#[cfg(not(unix))]
fn terminal_ready() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::judge::Claim;
    use crate::types::EntityType;

    #[test]
    fn a_non_interactive_confirmer_always_masks_and_never_prompts() {
        let candidate = Candidate {
            text: "山田太郎",
            kind: EntityType::Person,
            claim: Claim::LexiconName,
            context: "本日は山田太郎さん",
        };
        assert!(!NonInteractive.available());
        assert_eq!(NonInteractive.ask(&candidate), Decision::Mask);
    }
}
