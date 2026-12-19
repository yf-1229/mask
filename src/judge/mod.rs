//! The local correctness judge: a second opinion on the ambiguous candidates.
//!
//! The rules, the dictionary and the lexicon produce *candidates*. Two of those
//! layers are guesses — a lexicon surname (`出口` is an exit far more often than
//! a person) and the conservative shapes (`2–4 kanji before an honorific`, a
//! key-shaped string). This module asks a local AI whether a candidate really
//! is what it looks like, and asks the human when the answer is unclear.
//!
//! Ordering, and why:
//!
//! 1. **Rule and dictionary spans are final.** A phone number and a term the
//!    operator registered need no opinion, and asking would cost latency and
//!    invite a wrong answer into the exact layer that is supposed to be exact.
//! 2. **Judged spans**: the lexicon name candidates and the conservative
//!    shapes ([`crate::types::Source::Ner`] and [`crate::types::Source::Suspect`]).
//! 3. **No judge configured** is the same as an ambiguous answer: the candidate
//!    is masked and reported. The conservative layer is what keeps that choice
//!    from leaking — over-masking is visible in the report, a miss is not.
//!
//! Where the candidates go: **loopback only**, unless `judge.allow_remote` is
//! recorded in mask.toml by a human. A candidate span carries the real value, so
//! a judge endpoint off the machine would be the leak the tool exists to
//! prevent. That is checked when the config is loaded ([`JudgeConfig::validate`]),
//! not when the first candidate appears.

pub mod command;
pub mod confirm;
pub mod http;

use std::sync::Arc;

use anyhow::{bail, Result};
use serde::Deserialize;

use crate::detect::suspect::SuspicionKind;
use crate::types::{Entity, EntityType, Source};

use confirm::{Confirmer, Decision};

/// What the judge says about one candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// It is what it looks like: mask it.
    Confirm,
    /// It is not: leave the text alone.
    Reject,
    /// Not sure. The human decides, or — with no terminal — it is masked.
    Ambiguous,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Confirm => "confirm",
            Verdict::Reject => "reject",
            Verdict::Ambiguous => "ambiguous",
        }
    }

    /// Parse the one word a judge is asked to answer with. Unknown words are
    /// ambiguous on purpose: a judge that drifts from the format must not turn
    /// into a silent "reject".
    pub fn parse(word: &str) -> Verdict {
        match word.trim().trim_matches('"').to_ascii_lowercase().as_str() {
            "confirm" => Verdict::Confirm,
            "reject" => Verdict::Reject,
            _ => Verdict::Ambiguous,
        }
    }
}

/// Why a span is being judged, which is also what the judge is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// A lexicon surname in a name-shaped context.
    LexiconName,
    /// A 2–4 kanji run before an honorific that no detector claimed.
    HonorificName,
    /// A string too random to be prose.
    HighEntropy,
}

impl Claim {
    pub fn as_str(self) -> &'static str {
        match self {
            Claim::LexiconName => "person name (lexicon surname in a name position)",
            Claim::HonorificName => "person name (unmasked run before an honorific)",
            Claim::HighEntropy => "credential (key- or token-shaped string)",
        }
    }
}

/// One candidate, with the minimum context a judge needs. The value and the
/// context are the real text: this struct never escapes the judging path and is
/// never rendered into a report.
#[derive(Clone, Copy, Debug)]
pub struct Candidate<'a> {
    pub text: &'a str,
    pub kind: EntityType,
    pub claim: Claim,
    /// `context_chars` characters either side of the span, on the same line.
    pub context: &'a str,
}

/// Something that can answer `confirm | reject | ambiguous`. Implemented by the
/// OpenAI-compatible endpoint ([`http`]), by a local CLI ([`command`]), and by
/// test fakes.
pub trait Judge: Send + Sync {
    /// Never panics and never blocks past its own timeout: a judge that cannot
    /// answer returns [`Verdict::Ambiguous`], which the caller treats as "mask
    /// it and report it".
    fn verdict(&self, candidate: &Candidate<'_>) -> Verdict;

    /// Can this judge be reached at all? `mask setup --check` asks once with a
    /// synthetic candidate, so "reachable" is an observed answer rather than a
    /// reading of the endpoint string. The default is "no opinion", which the
    /// doctor reports as unknown rather than as a failure.
    fn probe(&self, _candidate: &Candidate<'_>) -> Result<()> {
        Ok(())
    }
}

/// What judging did to a run. Counts only — never a value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JudgeStats {
    pub confirm: usize,
    pub reject: usize,
    pub ambiguous: usize,
    /// Candidates the human answered (any of the four choices).
    pub answered: usize,
    /// Candidates kept because no judge and no human could rule them out.
    pub failed_closed: usize,
}

impl JudgeStats {
    pub fn add(&mut self, other: &JudgeStats) {
        self.confirm += other.confirm;
        self.reject += other.reject;
        self.ambiguous += other.ambiguous;
        self.answered += other.answered;
        self.failed_closed += other.failed_closed;
    }

    pub fn is_empty(&self) -> bool {
        *self == JudgeStats::default()
    }

    /// The one report line: `judge: confirm=n reject=n ambiguous=n / answered=n`.
    pub fn line(&self) -> String {
        format!(
            "  judge           confirm={} reject={} ambiguous={} / answered={}{}",
            self.confirm,
            self.reject,
            self.ambiguous,
            self.answered,
            if self.failed_closed > 0 {
                format!(" (masked fail-closed: {})", self.failed_closed)
            } else {
                String::new()
            }
        )
    }
}

/// The per-run adjudicator: a judge, a human, and the answers that stick.
///
/// `always` holds the values a human answered `[a]` for, so a run does not ask
/// about the same name on every line. It lives in the session, which is one
/// process, which is exactly the lifetime the promise has.
pub struct Adjudicator {
    judge: Option<Arc<dyn Judge>>,
    confirm: Option<Arc<dyn Confirmer>>,
    context_chars: usize,
    always: std::sync::Mutex<std::collections::HashSet<String>>,
    stats: std::sync::Mutex<JudgeStats>,
}

impl std::fmt::Debug for Adjudicator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Adjudicator")
            .field("judge", &self.judge.as_ref().map(|_| "<configured>"))
            .field("confirm", &self.confirm.is_some())
            .field("context_chars", &self.context_chars)
            .finish()
    }
}

impl Adjudicator {
    pub fn new(
        judge: Option<Arc<dyn Judge>>,
        confirm: Option<Arc<dyn Confirmer>>,
        context_chars: usize,
    ) -> Self {
        Adjudicator {
            judge,
            confirm,
            context_chars,
            always: std::sync::Mutex::new(std::collections::HashSet::new()),
            stats: std::sync::Mutex::new(JudgeStats::default()),
        }
    }

    /// No judge and no human: everything ambiguous fails closed to "mask it".
    /// This is the default, and it is what a run with a broken endpoint falls
    /// back to.
    pub fn conservative() -> Self {
        Adjudicator::new(None, None, 64)
    }

    /// Judge every entity that a layer marked as a guess, and keep or drop it.
    ///
    /// Rule and dictionary spans pass through untouched. Returns the accepted
    /// entities in their input order.
    pub fn adjudicate(&self, text: &str, entities: Vec<Entity>) -> Vec<Entity> {
        let mut kept: Vec<Entity> = Vec::with_capacity(entities.len());
        for entity in entities {
            let Some(claim) = claim_for(&entity) else {
                kept.push(entity);
                continue;
            };
            let candidate = Candidate {
                text: &text[entity.start..entity.end],
                kind: entity.kind,
                claim,
                context: context_around(text, entity.start, entity.end, self.context_chars),
            };
            if self.accept(&candidate) {
                kept.push(entity);
            }
        }
        kept
    }

    fn accept(&self, candidate: &Candidate<'_>) -> bool {
        let mut stats = JudgeStats::default();
        let accepted = self.decide(candidate, &mut stats);
        if let Ok(mut total) = self.stats.lock() {
            total.add(&stats);
        }
        accepted
    }

    fn decide(&self, candidate: &Candidate<'_>, stats: &mut JudgeStats) -> bool {
        // An answer a human already gave for this exact value stands for the
        // rest of the run: `[a]` means "stop asking about this one".
        if let Ok(always) = self.always.lock() {
            if always.contains(candidate.text) {
                stats.confirm += 1;
                return true;
            }
        }
        let verdict = match self.judge.as_ref() {
            Some(judge) => judge.verdict(candidate),
            None => Verdict::Ambiguous,
        };
        match verdict {
            Verdict::Confirm => {
                stats.confirm += 1;
                true
            }
            Verdict::Reject => {
                stats.reject += 1;
                false
            }
            Verdict::Ambiguous => {
                stats.ambiguous += 1;
                self.ask(candidate, stats)
            }
        }
    }

    /// Put an ambiguous candidate to the human. Without a promptable terminal
    /// (a pipe, CI, `--no-interactive`) the answer is "mask it": the failure
    /// direction this tool promises.
    fn ask(&self, candidate: &Candidate<'_>, stats: &mut JudgeStats) -> bool {
        let Some(confirmer) = self.confirm.as_ref() else {
            stats.failed_closed += 1;
            return true;
        };
        if !confirmer.available() {
            stats.failed_closed += 1;
            return true;
        }
        stats.answered += 1;
        match confirmer.ask(candidate) {
            Decision::Mask => true,
            Decision::Skip => false,
            Decision::AlwaysMask => {
                if let Ok(mut always) = self.always.lock() {
                    always.insert(candidate.text.to_string());
                }
                true
            }
            // Registering is the operator's own action (`mask dict add` does
            // the same validation); the candidate is masked in this run either
            // way, and from the next run the dictionary settles it without a
            // judge at all.
            Decision::AddToDictionary => true,
        }
    }

    pub fn stats(&self) -> JudgeStats {
        self.stats.lock().map(|stats| *stats).unwrap_or_default()
    }
}

/// Which layer a span came from, when that layer is a guess.
fn claim_for(entity: &Entity) -> Option<Claim> {
    match entity.source {
        Source::Rule | Source::Dict => None,
        Source::Ner => Some(Claim::LexiconName),
        Source::Suspect => match entity.kind {
            EntityType::Secret => Some(Claim::HighEntropy),
            _ => Some(Claim::HonorificName),
        },
    }
}

/// `context_chars` characters either side of the span, clipped to its line so
/// the judge never sees more of the document than it needs.
fn context_around(text: &str, start: usize, end: usize, context_chars: usize) -> &str {
    if context_chars == 0 {
        return "";
    }
    let line_start = text[..start].rfind('\n').map_or(0, |index| index + 1);
    let line_end = text[end..]
        .find('\n')
        .map_or(text.len(), |index| end + index);
    let before: Vec<char> = text[line_start..start].chars().collect();
    let after: Vec<char> = text[end..line_end].chars().collect();
    let from = before.len().saturating_sub(context_chars);
    let take = after.len().min(context_chars);
    let start_byte = line_start + before[..from].iter().map(|c| c.len_utf8()).sum::<usize>();
    let end_byte = end + after[..take].iter().map(|c| c.len_utf8()).sum::<usize>();
    &text[start_byte..end_byte]
}

/// The `[judge]` section of mask.toml.
///
/// Two ways to ask: an OpenAI-compatible HTTP endpoint ([`http`]) or a local
/// command ([`command`]). Both may be absent, and then there is no judge — the
/// conservative layer is the whole answer, which is a supported way to run.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JudgeConfig {
    /// OpenAI-compatible base URL, e.g. `http://127.0.0.1:11434/v1`.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Model name for the endpoint (`qwen2.5:7b`, …). Defaults to the
    /// endpoint's own choice when a local server has a default model.
    #[serde(default)]
    pub model: Option<String>,
    /// A local CLI to run per candidate: stdin gets the candidate JSON, stdout
    /// must answer one verdict JSON line. Same shape as the HTTP judge, so a
    /// conversational local AI CLI can be registered here.
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// Seconds to wait for one verdict before treating it as ambiguous.
    #[serde(default = "default_timeout")]
    pub timeout_seconds: f64,
    /// Characters of context either side of the candidate.
    #[serde(default = "default_context_chars")]
    pub context_chars: usize,
    /// Accept a judge endpoint that is not on this machine. A human's recorded
    /// exception, in the same form `admin_allow_remote` had in 1.x: the
    /// candidates carry real values, so this sends them off the machine.
    #[serde(default)]
    pub allow_remote: bool,
}

fn default_timeout() -> f64 {
    10.0
}

fn default_context_chars() -> usize {
    64
}

/// The same values serde fills in for a missing key, so a `JudgeConfig` built in
/// code (a test, the doctor) behaves like one read from the config file.
impl Default for JudgeConfig {
    fn default() -> Self {
        JudgeConfig {
            endpoint: None,
            model: None,
            command: None,
            timeout_seconds: default_timeout(),
            context_chars: default_context_chars(),
            allow_remote: false,
        }
    }
}

impl JudgeConfig {
    /// Is there something to ask?
    pub fn is_configured(&self) -> bool {
        self.endpoint.is_some() || self.command.is_some()
    }

    /// Check the section once, when the config is loaded.
    ///
    /// Fail-closed decisions here, not at the first candidate:
    /// - both an endpoint and a command: ambiguous, refuse rather than pick
    /// - a model without an endpoint: a typo'd section, refuse
    /// - an endpoint that is not loopback without `allow_remote`: refuse
    /// - a command with an empty argv: refuse
    pub fn validate(&self) -> Result<()> {
        if self.endpoint.is_some() && self.command.is_some() {
            bail!(
                "judge.endpoint and judge.command are both set: name one. The endpoint is an \
                 OpenAI-compatible HTTP server, the command is a local CLI; mask asks exactly \
                 one of them"
            );
        }
        if self.model.is_some() && self.endpoint.is_none() {
            bail!("judge.model needs judge.endpoint (a model name alone has nothing to talk to)");
        }
        if let Some(command) = &self.command {
            if command.is_empty() || command[0].trim().is_empty() {
                bail!("judge.command is empty: name the executable and its arguments");
            }
        }
        if let Some(endpoint) = &self.endpoint {
            let host = endpoint_host(endpoint)?;
            if !host_is_loopback(&host) && !self.allow_remote {
                bail!(
                    "judge.endpoint {endpoint:?} is not on this machine ({host}). Candidates \
                     carry the real values, so they may only be sent to a local judge; if this \
                     really is your own machine's address, record judge.allow_remote = true in \
                     mask.toml"
                );
            }
        }
        if self.timeout_seconds <= 0.0 {
            bail!("judge.timeout_seconds must be positive");
        }
        Ok(())
    }

    /// The judge this config describes, if any.
    pub fn build(&self) -> Option<Arc<dyn Judge>> {
        if let Some(command) = &self.command {
            return Some(Arc::new(command::CommandJudge::new(
                command.clone(),
                self.timeout_seconds,
            )));
        }
        self.endpoint.as_ref().map(|endpoint| {
            Arc::new(http::HttpJudge::new(
                endpoint.clone(),
                self.model.clone(),
                self.timeout_seconds,
            )) as Arc<dyn Judge>
        })
    }
}

/// The host part of an `http(s)://host[:port]/path` URL.
fn endpoint_host(endpoint: &str) -> Result<String> {
    let trimmed = endpoint.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        bail!("judge.endpoint must start with http:// or https://");
    };
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        bail!("judge.endpoint must be http:// or https://, got {scheme:?}");
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if host.is_empty() {
        bail!("judge.endpoint names no host");
    }
    // `[::1]:8080` keeps its brackets off for the comparison.
    let bare = if let Some(stripped) = host.strip_prefix('[') {
        stripped
            .split_once(']')
            .map_or(host, |(literal, _)| literal)
    } else {
        host.rsplit_once(':')
            .filter(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
            .map_or(host, |(name, _)| name)
    };
    Ok(bare.to_string())
}

/// A judge on this machine is `127.0.0.1`, `::1`, another 127/8 address, or
/// `localhost`. Parsed as an address, not string-matched: `127.0.0.1.evil.example`
/// is not loopback.
fn host_is_loopback(host: &str) -> bool {
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => host.eq_ignore_ascii_case("localhost"),
    }
}

/// The prompt a judge is asked to answer. Kept here so the HTTP and the command
/// judge ask the same question.
pub fn instructions() -> &'static str {
    "You check candidate spans from a Japanese/English text that a privacy tool is about to \
     pseudonymize. For the candidate, answer with one word on the first line: \"confirm\" if the \
     span really is the claimed kind of information, \"reject\" if it is an ordinary word, a \
     place name, a product or otherwise not the claimed kind, or \"ambiguous\" if you cannot tell. \
     Keep any explanation to one short line. Never repeat the whole document."
}

/// The per-candidate user message: claim, candidate, context.
pub fn prompt(candidate: &Candidate<'_>) -> String {
    format!(
        "claimed kind: {}\ncandidate: {}\ncontext: {}\nanswer (confirm|reject|ambiguous):",
        candidate.claim.as_str(),
        candidate.text,
        candidate.context
    )
}

/// Read a verdict out of a judge's answer.
///
/// A verdict is only read from a position that *claims* to be the verdict: a
/// JSON `verdict` member, a line whose label names the verdict (the text before
/// the first `:`/`=`/`-`, lowercased and trimmed of markup, must be exactly
/// `verdict`, `answer` or `judgement`), or a line that opens with one of the
/// three words (markdown emphasis and quotes stripped). Prose is not searched
/// for the earliest keyword: "this is not a reject case, … Verdict: confirm"
/// mentions reject first, and reading that as [`Verdict::Reject`] would leave
/// the value unmasked. Three positions that only *look* like claims are read as
/// nothing, on purpose:
///
/// - the word after a separator on a line whose label names no verdict
///   (`Note: "reject" …` — `Note` claims nothing, so `reject` stays prose);
/// - a quoted, bulleted or headed line (`> reject`, `- reject`, `# confirm` —
///   the marker is kept, so the line does not open with a verdict word);
/// - the first ASCII run anywhere in a line (`これはrejectです` — a word is
///   only read at the very start of a line, so non-ASCII prose claims nothing).
///
/// When the claiming positions disagree, the answer is ambiguous rather than a
/// silent "reject": a judge that contradicts itself must not unmask a value.
/// Anything unrecognised is [`Verdict::Ambiguous`], which masks when no human
/// is there to decide — the same fail-closed direction as a judge that never
/// answered.
pub fn parse_answer(answer: &str) -> Verdict {
    if let Some(verdict) = verdict_member(answer) {
        return verdict;
    }
    let mut reads: Vec<Verdict> = Vec::new();
    for line in answer.lines() {
        let line = strip_answer_markup(line.trim());
        if line.is_empty() {
            continue;
        }
        // A line that opens with one of the three words claims the verdict.
        let opening = Verdict::parse(first_word(line));
        if opening != Verdict::Ambiguous {
            reads.push(opening);
        }
        // `Verdict: confirm` — but only when the pre-separator text actually
        // names the verdict; the word after a separator on any other line is
        // prose and stays unread.
        if let Some((label, rest)) = line.split_once([':', '=', '-']) {
            if is_verdict_label(label) {
                let labelled = Verdict::parse(first_word(strip_answer_markup(rest)));
                if labelled != Verdict::Ambiguous {
                    reads.push(labelled);
                }
            }
        }
    }
    // One claim, or several that agree, is the verdict. Claims that conflict
    // fail closed to ambiguous.
    let Some(&first) = reads.first() else {
        return Verdict::Ambiguous;
    };
    if reads.iter().all(|read| *read == first) {
        first
    } else {
        Verdict::Ambiguous
    }
}

/// The run of ASCII letters a line opens with, which is the word a verdict
/// line starts with (`**Reject**`, `"confirm"`, once markup is stripped).
/// Anchored at the start on purpose: the first ASCII run *anywhere* in a line
/// would let non-ASCII prose containing a Latin verdict word claim the verdict.
fn first_word(text: &str) -> &str {
    let end = text
        .find(|c: char| !c.is_ascii_alphabetic())
        .unwrap_or(text.len());
    &text[..end]
}

/// Drop the markdown emphasis and quotes a judge wraps its one-word answer
/// in, so `**Reject**` and `"confirm"` are read as the words they are. Quote,
/// bullet and heading markers (`>`, `-`, `#`) are kept on purpose: a quoted,
/// bulleted or headed line must not come to open with a verdict word and pose
/// as a verdict line.
fn strip_answer_markup(line: &str) -> &str {
    line.trim_start_matches(['*', '_', '`', '"', '\'', ' ', '\t'])
        .trim_start()
}

/// Does the pre-separator text of a line name the verdict? Lowercased and
/// trimmed of whitespace and the emphasis/quote markup a judge wraps its label
/// in, it must be exactly one of the three label words — `Note: …`,
/// `my verdict: …` and `> Verdict: …` name nothing, and the words after their
/// separators stay unread.
fn is_verdict_label(label: &str) -> bool {
    matches!(
        label
            .trim_matches(|c: char| c.is_whitespace() || matches!(c, '*' | '_' | '`' | '"' | '\''))
            .to_ascii_lowercase()
            .as_str(),
        "verdict" | "answer" | "judgement"
    )
}

/// A JSON answer's `verdict` member, if the reply is JSON (with or without a
/// fenced code block around it).
fn verdict_member(answer: &str) -> Option<Verdict> {
    let trimmed = answer.trim();
    let json = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .and_then(|rest| rest.strip_suffix("```"))
        .unwrap_or(trimmed);
    let value: serde_json::Value = serde_json::from_str(json.trim()).ok()?;
    let member = value
        .get("verdict")
        .or_else(|| value.get("answer"))
        .or_else(|| value.get("judgement"))?;
    member.as_str().map(Verdict::parse)
}

/// The label a suspicion of this shape carries, for the report.
pub fn suspicion_claim(kind: SuspicionKind) -> Claim {
    match kind {
        SuspicionKind::HonorificName => Claim::HonorificName,
        SuspicionKind::HighEntropy => Claim::HighEntropy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample<'a>(text: &'a str, context: &'a str) -> Candidate<'a> {
        Candidate {
            text,
            kind: EntityType::Person,
            claim: Claim::LexiconName,
            context,
        }
    }

    #[test]
    fn verdicts_parse_from_a_chatty_answer() {
        assert_eq!(parse_answer("confirm"), Verdict::Confirm);
        assert_eq!(
            parse_answer("Sure.\n**Reject** — this is a place name."),
            Verdict::Reject
        );
        assert_eq!(parse_answer("ambiguous: not sure"), Verdict::Ambiguous);
        assert_eq!(parse_answer("no idea"), Verdict::Ambiguous);
        assert_eq!(
            parse_answer(r#"{"verdict": "confirm", "reason": "a name"}"#),
            Verdict::Confirm
        );
        assert_eq!(
            parse_answer("```json\n{\"verdict\": \"reject\"}\n```"),
            Verdict::Reject
        );
        assert_eq!(parse_answer("Verdict: confirm"), Verdict::Confirm);
    }

    #[test]
    fn a_reject_mentioned_in_prose_never_unmasks() {
        // The earliest-keyword read took "reject" from the explanation and
        // returned Reject, so the value was written unmasked.
        assert_eq!(
            parse_answer("This is not a reject case.\nVerdict: confirm"),
            Verdict::Confirm
        );
        assert_eq!(
            parse_answer("It is not a reject case at all; the word reject is a verb here."),
            Verdict::Ambiguous
        );
        assert_eq!(parse_answer("I would not reject it."), Verdict::Ambiguous);
    }

    #[test]
    fn a_keyword_in_a_position_that_claims_nothing_never_unmasks() {
        // Run-4 finding judge-answer-parser-prose-position-inverts-verdict:
        // each shape below used to read Reject before the line naming the
        // actual verdict, dropping the span and leaving the value unmasked.
        // (a) the post-separator word of a line whose label names no verdict
        assert_eq!(
            parse_answer("Note: \"reject\" here is a verb, not a verdict. Verdict: confirm"),
            Verdict::Ambiguous
        );
        assert_eq!(parse_answer("Note: reject"), Verdict::Ambiguous);
        // (b) a quoted or bulleted line keeps its marker, so it does not open
        // with the verdict word; the labelled line that follows is still read
        assert_eq!(
            parse_answer("> reject\nThe span looks like a family name. Verdict: confirm"),
            Verdict::Ambiguous
        );
        assert_eq!(parse_answer("> reject\nVerdict: confirm"), Verdict::Confirm);
        assert_eq!(parse_answer("- reject\nVerdict: confirm"), Verdict::Confirm);
        assert_eq!(parse_answer("> reject"), Verdict::Ambiguous);
        assert_eq!(parse_answer("- reject"), Verdict::Ambiguous);
        // (c) a word is only read at the start of a line, so non-ASCII prose
        // containing a Latin verdict word claims nothing
        assert_eq!(
            parse_answer("これはrejectではありません\nVerdict: confirm"),
            Verdict::Confirm
        );
        assert_eq!(
            parse_answer("これはrejectではありません"),
            Verdict::Ambiguous
        );
    }

    #[test]
    fn only_a_verdict_label_unlocks_the_post_separator_word() {
        assert_eq!(parse_answer("Verdict: confirm"), Verdict::Confirm);
        assert_eq!(parse_answer("answer: reject"), Verdict::Reject);
        assert_eq!(parse_answer("Judgement: confirm"), Verdict::Confirm);
        assert_eq!(parse_answer("Answer = confirm"), Verdict::Confirm);
        assert_eq!(parse_answer("**Verdict**: confirm"), Verdict::Confirm);
        // Any other label — even one that merely contains a label word — leaves
        // the word after the separator unread.
        assert_eq!(parse_answer("my verdict: reject"), Verdict::Ambiguous);
        assert_eq!(parse_answer("The answer: reject"), Verdict::Ambiguous);
        assert_eq!(parse_answer("> Verdict: reject"), Verdict::Ambiguous);
    }

    #[test]
    fn conflicting_claims_fail_closed() {
        // Two positions that both claim the verdict but disagree are ambiguous,
        // never a silent "reject" (or a silent "confirm").
        assert_eq!(parse_answer("confirm\nVerdict: reject"), Verdict::Ambiguous);
        assert_eq!(parse_answer("reject\nVerdict: confirm"), Verdict::Ambiguous);
        assert_eq!(
            parse_answer("Verdict: confirm\nVerdict: reject"),
            Verdict::Ambiguous
        );
        // Claims that agree still read.
        assert_eq!(parse_answer("confirm\nVerdict: confirm"), Verdict::Confirm);
        assert_eq!(parse_answer("reject\nVerdict: reject"), Verdict::Reject);
    }

    #[test]
    fn plain_one_word_answers_still_read() {
        // The hardening must not cost the judge its plain answer formats.
        assert_eq!(parse_answer("confirm"), Verdict::Confirm);
        assert_eq!(parse_answer("reject"), Verdict::Reject);
        assert_eq!(parse_answer("\"confirm\""), Verdict::Confirm);
        assert_eq!(
            parse_answer("**Reject** — this is a place name."),
            Verdict::Reject
        );
        assert_eq!(
            parse_answer("confirm\nThe span is a family name."),
            Verdict::Confirm
        );
        assert_eq!(
            parse_answer("reject\nIt is a place name, not a person."),
            Verdict::Reject
        );
    }

    #[test]
    fn the_reading_helpers_are_anchored_and_label_gated() {
        // first_word reads only the run of letters a line opens with.
        assert_eq!(first_word("confirm"), "confirm");
        assert_eq!(first_word("Reject** — a place name"), "Reject");
        assert_eq!(first_word("これはrejectではありません"), "");
        assert_eq!(first_word("> reject"), "");
        assert_eq!(first_word("- reject"), "");
        // strip_answer_markup keeps quote, bullet and heading markers.
        assert_eq!(strip_answer_markup("**Reject**"), "Reject**");
        assert_eq!(strip_answer_markup("\"confirm\""), "confirm\"");
        assert_eq!(strip_answer_markup("> reject"), "> reject");
        assert_eq!(strip_answer_markup("- reject"), "- reject");
        assert_eq!(strip_answer_markup("# confirm"), "# confirm");
        // is_verdict_label accepts exactly the three label words, however
        // wrapped, and nothing that merely contains one.
        for good in [
            "Verdict",
            " verdict ",
            "**Verdict**",
            "VERDICT",
            "answer",
            "Judgement",
        ] {
            assert!(is_verdict_label(good), "{good:?}");
        }
        for bad in ["", "Note", "my verdict", "> Verdict", "verdicts", "reject"] {
            assert!(!is_verdict_label(bad), "{bad:?}");
        }
    }

    #[test]
    fn context_is_clipped_to_the_line_and_the_budget() {
        let text = "前の行\nabc山田太郎def\n次の行";
        let start = text.find("山田太郎").expect("present");
        let end = start + "山田太郎".len();
        let context = context_around(text, start, end, 2);
        assert_eq!(context, "bc山田太郎de");
        let whole_line = context_around(text, start, end, 64);
        assert_eq!(whole_line, "abc山田太郎def");
        assert!(!whole_line.contains('\n'));
    }

    #[test]
    fn only_guess_layers_are_judged() {
        let rule = Entity::new(EntityType::Phone, 0, 3, "123", 1.0, Source::Rule);
        let dict = Entity::new(EntityType::Person, 0, 3, "田中", 1.0, Source::Dict);
        let ner = Entity::new(EntityType::Person, 0, 3, "出口", 1.0, Source::Ner);
        let suspect = Entity::new(EntityType::Secret, 0, 3, "abc", 1.0, Source::Suspect);
        assert_eq!(claim_for(&rule), None);
        assert_eq!(claim_for(&dict), None);
        assert_eq!(claim_for(&ner), Some(Claim::LexiconName));
        assert_eq!(claim_for(&suspect), Some(Claim::HighEntropy));
    }

    struct Fixed(Verdict);

    impl Judge for Fixed {
        fn verdict(&self, _candidate: &Candidate<'_>) -> Verdict {
            self.0
        }
    }

    struct Silent;

    impl Confirmer for Silent {
        fn available(&self) -> bool {
            false
        }
        fn ask(&self, _candidate: &Candidate<'_>) -> Decision {
            unreachable!("not available")
        }
    }

    #[test]
    fn a_reject_drops_the_span_and_a_confirm_keeps_it() {
        let text = "出口は混んでいる";
        let entity = Entity::new(EntityType::Person, 0, 6, "出口", 1.0, Source::Ner);
        let reject = Adjudicator::new(Some(Arc::new(Fixed(Verdict::Reject))), None, 64);
        assert!(reject.adjudicate(text, vec![entity.clone()]).is_empty());
        let confirm = Adjudicator::new(Some(Arc::new(Fixed(Verdict::Confirm))), None, 64);
        assert_eq!(confirm.adjudicate(text, vec![entity]).len(), 1);
    }

    #[test]
    fn an_ambiguous_candidate_without_a_terminal_is_masked() {
        let text = "山田太郎さん";
        let entity = Entity::new(EntityType::Person, 0, 12, "山田太郎", 1.0, Source::Ner);
        let adjudicator = Adjudicator::new(
            Some(Arc::new(Fixed(Verdict::Ambiguous))),
            Some(Arc::new(Silent)),
            64,
        );
        let kept = adjudicator.adjudicate(text, vec![entity]);
        assert_eq!(kept.len(), 1, "fail-closed keeps (masks) the candidate");
        let stats = adjudicator.stats();
        assert_eq!(stats.ambiguous, 1);
        assert_eq!(stats.failed_closed, 1);
    }

    #[test]
    fn no_judge_at_all_still_masks() {
        let text = "山田太郎さん";
        let entity = Entity::new(EntityType::Person, 0, 12, "山田太郎", 1.0, Source::Ner);
        let adjudicator = Adjudicator::conservative();
        assert_eq!(adjudicator.adjudicate(text, vec![entity]).len(), 1);
        assert_eq!(adjudicator.stats().ambiguous, 1);
    }

    #[test]
    fn a_non_loopback_endpoint_is_refused_at_load_time() {
        let remote = JudgeConfig {
            endpoint: Some("https://judge.example.test/v1".to_string()),
            ..JudgeConfig::default()
        };
        let error = remote.validate().expect_err("refuses");
        assert!(error.to_string().contains("judge.allow_remote"), "{error}");

        let allowed = JudgeConfig {
            allow_remote: true,
            ..remote
        };
        allowed
            .validate()
            .expect("a recorded exception is accepted");
    }

    #[test]
    fn loopback_endpoints_are_recognized_in_their_usual_shapes() {
        for good in [
            "http://127.0.0.1:11434/v1",
            "http://localhost:1234/v1",
            "http://[::1]:8080/v1",
            "http://127.5.6.7/v1",
        ] {
            let config = JudgeConfig {
                endpoint: Some(good.to_string()),
                ..JudgeConfig::default()
            };
            config
                .validate()
                .unwrap_or_else(|error| panic!("{good}: {error}"));
        }
        let remote = JudgeConfig {
            endpoint: Some("http://127.0.0.1.evil.example/v1".to_string()),
            ..JudgeConfig::default()
        };
        assert!(remote.validate().is_err());
    }

    #[test]
    fn an_endpoint_and_a_command_together_are_refused() {
        let config = JudgeConfig {
            endpoint: Some("http://127.0.0.1:1/v1".to_string()),
            command: Some(vec!["judge".to_string()]),
            ..JudgeConfig::default()
        };
        assert!(config.validate().is_err());
        let model_only = JudgeConfig {
            model: Some("qwen".to_string()),
            ..JudgeConfig::default()
        };
        assert!(model_only.validate().is_err());
    }

    #[test]
    fn the_defaults_are_a_decisecond_budget_and_a_short_context() {
        let config = JudgeConfig::default();
        assert_eq!(config.timeout_seconds, 10.0);
        assert_eq!(config.context_chars, 64);
        assert!(!config.is_configured());
    }

    #[test]
    fn the_prompt_names_the_claim_and_the_candidate() {
        let text = "本日は山田太郎さん";
        let start = text.find("山田太郎").unwrap();
        let candidate = Candidate {
            text: "山田太郎",
            kind: EntityType::Person,
            claim: Claim::LexiconName,
            context: &text[start - 6..],
        };
        let prompt = prompt(&candidate);
        assert!(prompt.contains("山田太郎"));
        assert!(prompt.contains("confirm|reject|ambiguous"));
        assert!(suspicion_claim(SuspicionKind::HighEntropy) == Claim::HighEntropy);
        let _ = sample("x", "y");
    }
}
