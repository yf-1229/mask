//! Structure mode: mask every noun and keep the predicate frame.
//!
//! Design: `docs/superpowers/specs/2026-12-13-structure-all-noun-mask-design.md`.
//!
//! The ordinary pipeline detects *likely PII* — an open set, so recall can
//! never be proven. This mode inverts the question: mask every **noun** and
//! keep everything else. "Is this a noun?" is a closed morphological task a
//! deterministic segmenter can answer, so the safety-critical judgement moves
//! from semantics to part-of-speech, where it can be re-checked by machine.
//!
//! What is masked (the built-in type table, [`label_for`]):
//!
//! - proper nouns: 人名 / 組織 / 場所 / その他名詞
//! - common nouns: その他名詞
//! - numbers: 数 (dates and amounts are masked by default; keeping them is a
//!   deliberate configuration, never the default)
//!
//! What is kept, on purpose:
//!
//! - predicates and their noun stems (`名詞-サ変接続`, `名詞-形容動詞語幹`) —
//!   `退院` `解雇` `確認` carry the sentence's meaning, and masking the
//!   predicate frame as well would leave a text nothing can be done with
//! - demonstratives (`名詞-代名詞`) — `それ` `これ` are the text's own
//!   co-reference; masking them would break the chain the reader follows
//! - suffixes and non-independent nouns (`さん` `様` `こと` `ため`)
//! - adverbs-as-nouns (`今日` `すべて`)
//!
//! Invariants this module enforces before it hands anything back:
//!
//! 1. **The value gate.** No raw value this run bound survives in the masked
//!    text (the same positive control the rest of the tool uses).
//! 2. **The noun gate.** Re-segmenting the output finds no maskable noun
//!    outside a `⟦…⟧` token. A miss by the masker cannot stay silent: it is
//!    a refusal with a line number, never a warning.
//!
//! ## The union layer (`[structure] command`)
//!
//! The tokenizer is deterministic, which is also its blind spot: a compound
//! made only of kept classes (`契約書` = サ変接続 + 接尾) is invisible to it, and
//! the re-parse gate shares that blind spot. A configured local structurer is
//! asked for the nouns it sees, and the two results are **unioned**: masking
//! is the union of both, so a miss needs both layers to miss the same span.
//!
//! The contract mirrors `judge.command` — text on **stdin**, one JSON object on
//! **stdout**, stderr ignored, nothing spawned through a shell, a timeout that
//! kills the child. Disagreement is reported as counts. A structurer that is
//! *configured but does not answer* refuses the run: a layer that silently
//! disappears is the one failure this mode will not have. With no structurer
//! configured, the tokenizer is the whole answer — a supported way to run.
//!
//! ## Registered terms (`dictionary.tsv`)
//!
//! A term the operator registered is masked **whatever its part of speech**:
//! the dictionary is an exact rule, so it outranks every keep decision this
//! module makes. `退院` registered as a person is masked inside `退院した`,
//! where the tokenizer keeps it as a predicate stem.
//!
//! The registration gate closes the loop: after masking, no registered term
//! may survive in the output — exact or NFKC-normalized, line by line — or
//! the run refuses (exit 1, nothing written). That is the one guarantee in
//! this mode that does not rest on detection recall: it is closed by
//! construction for the terms the operator listed. Detection stays the net
//! for names nobody registered yet (a first contact).
//!
//! The table is process-local and one-way: like a quick mask, nothing can
//! restore this output, because the mapping is not written down anywhere.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use lindera::dictionary::load_dictionary;
use lindera::mode::Mode;
use lindera::segmenter::Segmenter;

mod table;

pub use table::{ProjectTypes, TypeTable, BUILT_IN, FALLBACK};

use crate::detect::dictionary::UserDictionary;
use crate::gate;
use crate::normalize::normalize_key;
use crate::types::EntityType;

const TOKEN_OPEN: char = '⟦';
const TOKEN_CLOSE: char = '⟧';

/// How many times the noun gate may re-mask before it refuses. A pass can
/// expose a neighbour whose part of speech changed (`⟦数…⟧件`); four passes
/// settle every realistic text, and a text that does not settle is refused
/// rather than looped on.
const MAX_GATE_PASSES: usize = 4;

/// The built-in type table: IPADIC part-of-speech details → structure label.
///
/// `None` means "keep it". The categories kept are listed in the module
/// documentation; every one of them is a deliberate part of the frame, not an
/// oversight. Anything maskable that is not recognized here falls to
/// `その他名詞` — the fail-closed direction is "mask as a plain noun", never
/// "leave it".
pub fn label_for(details: &[&str]) -> Option<&'static str> {
    if details.first().copied() != Some("名詞") {
        return None;
    }
    match details.get(1).copied().unwrap_or("*") {
        "固有名詞" => Some(match details.get(2).copied().unwrap_or("*") {
            "人名" => "人名",
            "地域" => "場所",
            "組織" => "組織",
            _ => "その他名詞",
        }),
        "一般" => Some("その他名詞"),
        "数" => Some("数"),
        // 代名詞 / サ変接続 / 形容動詞語幹 / 接尾 / 非自立 / 副詞可能: kept.
        _ => None,
    }
}

/// True for the place suffixes IPADIC tags as `名詞,接尾,地域` — `都` `道` `府`
/// `県` `市` `区` `町` `村` `郡`.
///
/// They are kept tokens on their own (a bare `都` is not a name), but after a
/// masked place they are the rest of that name, so [`StructureMasker::noun_spans`]
/// folds them into the span.
fn is_place_suffix(details: &[&str]) -> bool {
    details.first().copied() == Some("名詞")
        && details.get(1).copied() == Some("接尾")
        && details.get(2).copied() == Some("地域")
}

/// One merged noun span and the label it is masked as.
///
/// Adjacent maskable tokens merge into one span (`山田` + `太郎` →
/// `⟦人名yd27he3⟧`); when neighbours carry different labels the first one names the
/// span, because the head of a compound is the useful hint for a reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NounSpan {
    pub label: String,
    pub start: usize,
    pub end: usize,
}

/// The result of one structure-masking run.
pub struct MaskedText {
    /// Masked text (stdout material).
    pub text: String,
    /// How many spans each label covered (report material; never values).
    pub counts: BTreeMap<String, usize>,
    /// NFKC-normalized raw values this run bound, for the value gate.
    pub values: Vec<String>,
}

/// A maskable noun the masker failed to cover, located by line.
///
/// The label is a type name, never the value: this is a numbers-only report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NounLeak {
    pub line: usize,
    pub label: String,
}

/// Everything one run produced, gates included.
pub struct Outcome {
    pub masked: MaskedText,
    /// Values that survived masking (the existing output gate).
    pub value_hits: Vec<gate::GateHit>,
    /// Maskable nouns found outside a token on re-parse.
    pub noun_leaks: Vec<NounLeak>,
    /// Registered terms that survived masking, located by line.
    pub registered_leaks: Vec<NounLeak>,
    /// What the union layer contributed, when one was configured.
    pub union: Option<UnionStats>,
}

/// How the tokenizer and the local structurer agreed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnionStats {
    /// Spans the tokenizer proposed.
    pub tokenizer: usize,
    /// Spans the structurer proposed.
    pub model: usize,
    /// Spans only the structurer proposed (the union's additions).
    pub added: usize,
    /// Spans only the tokenizer proposed (the structurer did not name them).
    pub missed_by_model: usize,
}

impl Outcome {
    /// Nothing was written: the caller must refuse and exit 1.
    pub fn refused(&self) -> bool {
        !self.value_hits.is_empty()
            || !self.noun_leaks.is_empty()
            || !self.registered_leaks.is_empty()
    }
}

/// The deterministic segmenter plus the one-way pseudonym table.
pub struct StructureMasker {
    segmenter: Segmenter,
    capacity: u32,
    table: TypeTable,
}

impl StructureMasker {
    /// Load the embedded IPADIC dictionary.
    ///
    /// Fails closed: no dictionary means no output, never a pass-through.
    pub fn new(capacity: u32, table: TypeTable) -> Result<Self> {
        let dictionary = load_dictionary("embedded://ipadic")
            .map_err(|e| anyhow!("structure mode: cannot load the embedded dictionary: {e}"))?;
        let segmenter = Segmenter::new(Mode::Normal, dictionary, None);
        Ok(StructureMasker {
            segmenter,
            capacity: capacity.max(1),
            table,
        })
    }

    /// Every maskable noun span, merged where neighbours touch.
    pub fn noun_spans(&self, text: &str) -> Result<Vec<NounSpan>> {
        let mut tokens = self
            .segmenter
            .segment(Cow::Borrowed(text))
            .map_err(|e| anyhow!("structure mode: segmentation failed: {e}"))?;
        let mut spans: Vec<NounSpan> = Vec::new();
        for token in tokens.iter_mut() {
            let (start, end) = (token.byte_start, token.byte_end);
            let details = token.details();
            // A place suffix belongs to the name in front of it. Left outside,
            // `東京都港区` came back as `⟦場所…⟧都⟦場所…⟧区`: one name cut in
            // two, with a dangling 都/区 neither half explains.
            if is_place_suffix(&details) {
                if let Some(last) = spans.last_mut() {
                    if last.end == start {
                        last.end = end;
                    }
                }
                continue;
            }
            let Some(category) = label_for(&details) else {
                continue;
            };
            let label = self.table.display(category).to_string();
            if let Some(last) = spans.last_mut() {
                if last.end == start {
                    last.end = end;
                    continue;
                }
            }
            spans.push(NounSpan { label, start, end });
        }
        Ok(spans)
    }

    /// Mask every noun span with a per-label pseudonym token.
    pub fn mask(&self, text: &str) -> Result<MaskedText> {
        let spans = self.noun_spans(text)?;
        self.mask_spans(text, &spans)
    }

    /// Mask a given span list (the tokenizer's, or the union with the model's).
    pub fn mask_spans(&self, text: &str, spans: &[NounSpan]) -> Result<MaskedText> {
        let mut pseudonyms = NounPseudonyms::new(self.capacity);
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut values: Vec<String> = Vec::new();
        let text = self.mask_with(text, spans, &mut pseudonyms, &mut counts, &mut values)?;
        Ok(MaskedText {
            text,
            counts,
            values,
        })
    }

    /// Apply spans to `text`, accumulating into the caller's table, counters
    /// and bound-value list. The same pseudonym table is threaded through the
    /// gate passes, so one value keeps one token across the whole run.
    fn mask_with(
        &self,
        text: &str,
        spans: &[NounSpan],
        pseudonyms: &mut NounPseudonyms,
        counts: &mut BTreeMap<String, usize>,
        values: &mut Vec<String>,
    ) -> Result<String> {
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for span in spans {
            out.push_str(&text[cursor..span.start]);
            let raw = &text[span.start..span.end];
            let token = pseudonyms.assign(&span.label, raw)?;
            out.push_str(&token);
            *counts.entry(span.label.clone()).or_insert(0) += 1;
            values.push(normalize_key(raw));
            cursor = span.end;
        }
        out.push_str(&text[cursor..]);
        Ok(out)
    }

    /// Re-segment an output and report every maskable noun outside a token.
    ///
    /// This is the mode's own positive control: the tokenizer that did the
    /// masking re-reads the result, so a span the masker skipped appears here
    /// as a refusal instead of a silent miss.
    pub fn noun_leaks(&self, masked_text: &str) -> Result<Vec<NounLeak>> {
        Ok(self
            .maskable_outside_tokens(masked_text)?
            .into_iter()
            .map(|(start, _, label)| NounLeak {
                line: line_of(masked_text, start),
                label,
            })
            .collect())
    }

    /// The leaking spans themselves, for the gate's fixpoint pass.
    fn maskable_outside_tokens(&self, masked_text: &str) -> Result<Vec<(usize, usize, String)>> {
        let regions = token_regions(masked_text);
        let mut tokens = self
            .segmenter
            .segment(Cow::Borrowed(masked_text))
            .map_err(|e| anyhow!("structure mode: re-segmentation failed: {e}"))?;
        let mut leaks: Vec<(usize, usize, String)> = Vec::new();
        for token in tokens.iter_mut() {
            let Some(category) = label_for(&token.details()) else {
                continue;
            };
            // Start position, not full containment: re-segmenting may join a
            // token's last byte with the bracket (`…⟧件`), and a piece that
            // *begins* inside a region is the token's own text.
            let inside = regions
                .iter()
                .any(|(start, end)| token.byte_start >= *start && token.byte_start < *end);
            if inside {
                continue;
            }
            leaks.push((
                token.byte_start,
                token.byte_end,
                self.table.display(category).to_string(),
            ));
        }
        Ok(leaks)
    }
}

/// Mask `text` and run both gates. The caller writes nothing when
/// [`Outcome::refused`] is true.
///
/// `structurer` is the optional union layer: when it is configured but does
/// not answer, the run fails (exit 1) instead of quietly falling back to the
/// tokenizer alone.
pub fn run(
    text: &str,
    capacity: u32,
    structurer: Option<&Structurer>,
    table: TypeTable,
    registered: Option<&UserDictionary>,
) -> Result<Outcome> {
    let masker = StructureMasker::new(capacity, table)?;
    let mut spans = masker.noun_spans(text)?;
    if let Some(dictionary) = registered {
        spans = merge_registered(text, spans, dictionary, &masker.table);
    }
    let mut union_stats = None;
    if let Some(structurer) = structurer {
        let proposals = structurer.propose(text, &masker.table)?;
        let model = locate_proposals(text, &proposals);
        let (merged, stats) = union_spans(spans, model);
        spans = merged;
        union_stats = Some(stats);
    }
    let mut pseudonyms = NounPseudonyms::new(masker.capacity);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut values: Vec<String> = Vec::new();
    let mut masked_text =
        masker.mask_with(text, &spans, &mut pseudonyms, &mut counts, &mut values)?;

    // The noun gate is a fixpoint, not a single check. Masking a span can
    // change the part of speech of its neighbour (`⟦数…⟧件`: 件 stops being a
    // measure word once the numeral is gone), so a clean first pass can still
    // leave a maskable noun behind. Masking that too is the safe direction;
    // refusing would make the mode unusable on its own transformations. A
    // bounded number of passes, and a refusal when it does not settle.
    let mut leaks = masker.maskable_outside_tokens(&masked_text)?;
    let mut passes = 0usize;
    while !leaks.is_empty() && passes < MAX_GATE_PASSES {
        passes += 1;
        let extra: Vec<NounSpan> = leaks
            .iter()
            .map(|(start, end, label)| NounSpan {
                label: label.clone(),
                start: *start,
                end: *end,
            })
            .collect();
        masked_text = masker.mask_with(
            &masked_text,
            &extra,
            &mut pseudonyms,
            &mut counts,
            &mut values,
        )?;
        leaks = masker.maskable_outside_tokens(&masked_text)?;
    }

    let value_hits = gate::scan("structure", &masked_text, &values);
    let noun_leaks = if value_hits.is_empty() && !leaks.is_empty() {
        masker.noun_leaks(&masked_text)?
    } else {
        // A surviving value already refuses the output; re-parsing would only
        // add noise to the report.
        Vec::new()
    };
    let registered_leaks = match registered {
        Some(dictionary) if value_hits.is_empty() => {
            registered_leaks(&masked_text, dictionary, &masker.table)
        }
        _ => Vec::new(),
    };
    Ok(Outcome {
        masked: MaskedText {
            text: masked_text,
            counts,
            values,
        },
        value_hits,
        noun_leaks,
        registered_leaks,
        union: union_stats,
    })
}

// --- registered terms --------------------------------------------------------

/// The structure label a registered term is masked as.
///
/// The dictionary's types are the detection types; only the three the built-in
/// table names get their own label. Everything else (`address`, `phone`,
/// `secret`, …) lands on the fallback label, which masks — a registered term
/// can never be lost to a label mapping.
fn label_for_entity(kind: EntityType) -> &'static str {
    match kind {
        EntityType::Person => "人名",
        EntityType::Org => "組織",
        EntityType::Location => "場所",
        _ => FALLBACK,
    }
}

/// Merge span layers into hulls. The lower layer number names a span at an
/// equal start, so a registered term labels its own span and the tokenizer
/// outranks the model (the deterministic pillar wins the tie).
fn merge_spans(mut layers: Vec<(u8, NounSpan)>) -> Vec<NounSpan> {
    layers.sort_by_key(|(layer, span)| (span.start, *layer, span.end));
    let mut merged: Vec<NounSpan> = Vec::new();
    for (_, span) in layers {
        match merged.last_mut() {
            Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
            _ => merged.push(span),
        }
    }
    merged
}

/// Registered terms outrank every keep decision.
///
/// The dictionary matcher does the finding (longest term first, no overlap),
/// and the operator's type becomes the label. A registered term is masked even
/// where the tokenizer keeps its tokens: `退院した` with `退院` registered, or a
/// compound of kept classes.
fn merge_registered(
    text: &str,
    tokenizer: Vec<NounSpan>,
    dictionary: &UserDictionary,
    table: &TypeTable,
) -> Vec<NounSpan> {
    let mut layers: Vec<(u8, NounSpan)> = tokenizer.into_iter().map(|span| (1u8, span)).collect();
    for entity in dictionary.scan(text) {
        layers.push((
            0u8,
            NounSpan {
                label: table.display(label_for_entity(entity.kind)).to_string(),
                start: entity.start,
                end: entity.end,
            },
        ));
    }
    merge_spans(layers)
}

/// Every registered term that survived the mask, located by line.
///
/// Matching is NFKC-normalized per line, so a term re-rendered in a different
/// width is still the same registered string. The report carries the line and
/// the label, never the term.
fn registered_leaks(
    masked_text: &str,
    dictionary: &UserDictionary,
    table: &TypeTable,
) -> Vec<NounLeak> {
    let terms: Vec<(String, EntityType)> = dictionary
        .entries()
        .map(|(term, kind)| (normalize_key(term), kind))
        .collect();
    let mut leaks: Vec<NounLeak> = Vec::new();
    for (index, line) in masked_text.split('\n').enumerate() {
        let folded = normalize_key(line);
        for (term, kind) in &terms {
            if folded.contains(term.as_str()) {
                leaks.push(NounLeak {
                    line: index + 1,
                    label: table.display(label_for_entity(*kind)).to_string(),
                });
                break;
            }
        }
    }
    leaks
}

// --- the union layer ---------------------------------------------------------

/// One noun the local structurer named.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Proposal {
    surface: String,
    label: String,
}

/// The optional local structurer behind `[structure] command`.
///
/// The contract mirrors `judge.command`: the prompt and the text go in on
/// **stdin**, one JSON object comes back on **stdout**, stderr is ignored,
/// the argv is executed as given (no shell), and the timeout kills the child.
pub struct Structurer {
    argv: Vec<String>,
    timeout_seconds: f64,
}

impl Structurer {
    pub fn new(argv: Vec<String>, timeout_seconds: f64) -> Self {
        Structurer {
            argv,
            timeout_seconds,
        }
    }

    /// Ask the local model for its nouns.
    ///
    /// `Err` when it is configured but did not answer. Falling back to the
    /// tokenizer here would make a configured safety layer disappear without
    /// a word, which is exactly the failure this mode refuses.
    fn propose(&self, text: &str, table: &TypeTable) -> Result<Vec<Proposal>> {
        let answer = self.ask(text, table).ok_or_else(|| {
            anyhow!(
                "structure mode: the structurer `{}` did not answer (expected exit 0 and one \
                 JSON object on stdout). Nothing was written — fix `[structure] command`, or \
                 remove it to run tokenizer-only",
                self.argv.join(" ")
            )
        })?;
        parse_proposals(&answer, table)
    }

    /// Run the command with the prompt on stdin; `None` on any failure,
    /// including the timeout (the child is killed).
    fn ask(&self, text: &str, table: &TypeTable) -> Option<String> {
        let (program, args) = self.argv.split_first()?;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        if let Some(mut stdin) = child.stdin.take() {
            // A structurer that closes stdin early is answering from its own
            // args; a write error is not fatal on its own.
            let _ = stdin.write_all(prompt(text, table).as_bytes());
        }
        let deadline = Instant::now() + Duration::from_secs_f64(self.timeout_seconds.max(0.1));
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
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

/// The one prompt the structurer is asked. The label list is closed: an
/// answer outside it lands on `その他名詞`, which masks — the answer can add
/// coverage, never subtract it.
fn prompt(text: &str, table: &TypeTable) -> String {
    format!(
        "You extract Japanese nouns. List every noun in the text below, including compound \
         nouns a part-of-speech tagger would split (e.g. 契約書). Answer with ONE JSON object \
         and nothing else, choosing each label from: {}.\n\
         {{\"nouns\":[{{\"surface\":\"…\",\"label\":\"{}\"}}]}}\n\
         Text:\n{text}\n",
        table.prompt_labels().join(" "),
        FALLBACK
    )
}

/// Parse the structurer's answer: `{"nouns": ["…", {"surface": "…", "label": "…"}]}`.
fn parse_proposals(answer: &str, table: &TypeTable) -> Result<Vec<Proposal>> {
    let start = answer
        .find('{')
        .ok_or_else(|| anyhow!("structure mode: the structurer answered without a JSON object"))?;
    let end = answer
        .rfind('}')
        .ok_or_else(|| anyhow!("structure mode: the structurer answered without a JSON object"))?;
    let value: serde_json::Value = serde_json::from_str(&answer[start..=end])
        .map_err(|e| anyhow!("structure mode: the structurer answer is not valid JSON: {e}"))?;
    let items = value
        .get("nouns")
        .and_then(|nouns| nouns.as_array())
        .ok_or_else(|| anyhow!("structure mode: the structurer answer has no \"nouns\" array"))?;
    let mut proposals = Vec::new();
    for item in items {
        let (surface, label) = match item {
            serde_json::Value::String(surface) => (surface.clone(), FALLBACK.to_string()),
            serde_json::Value::Object(object) => {
                let Some(surface) = object.get("surface").and_then(|s| s.as_str()) else {
                    continue;
                };
                let label = object
                    .get("label")
                    .and_then(|l| l.as_str())
                    .map(|name| table.display(name).to_string())
                    .unwrap_or_else(|| FALLBACK.to_string());
                (surface.to_string(), label)
            }
            _ => continue,
        };
        if surface.trim().is_empty() {
            continue;
        }
        proposals.push(Proposal { surface, label });
    }
    Ok(proposals)
}

/// Find every occurrence of each proposed surface in the text.
fn locate_proposals(text: &str, proposals: &[Proposal]) -> Vec<NounSpan> {
    let mut spans: Vec<NounSpan> = Vec::new();
    for proposal in proposals {
        let surface = proposal.surface.as_str();
        let mut from = 0usize;
        while let Some(offset) = text[from..].find(surface) {
            let start = from + offset;
            spans.push(NounSpan {
                label: proposal.label.clone(),
                start,
                end: start + surface.len(),
            });
            from = start + surface.len();
            if from >= text.len() {
                break;
            }
        }
    }
    spans.sort_by_key(|span| (span.start, span.end));
    spans.dedup_by(|a, b| a.start == b.start && a.end == b.end);
    spans
}

/// Union the two layers: mask the union, count the disagreement.
///
/// Overlapping or touching spans merge into one hull; the leftmost span names
/// it, and the tokenizer sorts first at the same start, so the deterministic
/// pillar's label wins over the model's.
fn union_spans(tokenizer: Vec<NounSpan>, model: Vec<NounSpan>) -> (Vec<NounSpan>, UnionStats) {
    let overlaps = |a: &NounSpan, b: &NounSpan| a.start < b.end && b.start < a.end;
    let added = model
        .iter()
        .filter(|m| !tokenizer.iter().any(|t| overlaps(t, m)))
        .count();
    let missed_by_model = tokenizer
        .iter()
        .filter(|t| !model.iter().any(|m| overlaps(m, t)))
        .count();
    let stats = UnionStats {
        tokenizer: tokenizer.len(),
        model: model.len(),
        added,
        missed_by_model,
    };
    let all: Vec<(u8, NounSpan)> = tokenizer
        .into_iter()
        .map(|span| (0u8, span))
        .chain(model.into_iter().map(|span| (1u8, span)))
        .collect();
    (merge_spans(all), stats)
}

// --- pseudonyms --------------------------------------------------------------

/// One-way pseudonym assignment: `(label, value)` → `⟦label<suffix>⟧`.
///
/// The suffix is a **random handle**, not a hash of the value. A value hash
/// would be deterministic across runs, but the domains are far too small for
/// that to be safe: 10^4 four-digit numbers, ~10^5 Japanese surnames, a few
/// thousand dates — an unsalted hash of those is reversed by enumerating the
/// candidates. A random handle has the same strength as the main table's
/// shuffled id pool (`crate::replace`) without looking like a count, and it
/// carries no positional meaning: `⟦人名yd27he3⟧` is not "the first person".
struct NounPseudonyms {
    capacity: u32,
    /// Distinct values bound per label, so the session limit still applies.
    used: HashMap<String, HashSet<String>>,
    bound: HashMap<(String, String), String>,
}

/// Length of a token suffix: 31^8 ≈ 8.6e11 handles, short enough for a model
/// to echo verbatim and long enough that guessing another entity's handle is
/// not a reachable strategy.
const SUFFIX_LEN: usize = 8;

/// Lowercase alphanumerics minus look-alikes (`0`/`o`, `1`/`l`/`i`), so a
/// human reading a report and a model echoing a token never confuse two
/// handles.
const SUFFIX_ALPHABET: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyz";

impl NounPseudonyms {
    fn new(capacity: u32) -> Self {
        NounPseudonyms {
            capacity,
            used: HashMap::new(),
            bound: HashMap::new(),
        }
    }

    fn assign(&mut self, label: &str, value: &str) -> Result<String> {
        let key = (label.to_string(), normalize_key(value));
        if let Some(suffix) = self.bound.get(&key) {
            return Ok(token(label, suffix));
        }
        let used = self.used.entry(label.to_string()).or_default();
        if used.len() as u32 >= self.capacity {
            bail!(
                "structure mode: the {label} table is full ({} distinct spans). Raise \
                 `session.capacity` and run it again; nothing was written",
                self.capacity
            );
        }
        let suffix = loop {
            let candidate = random_suffix();
            if used.insert(candidate.clone()) {
                break candidate;
            }
        };
        self.bound.insert(key, suffix.clone());
        Ok(token(label, &suffix))
    }
}

fn token(label: &str, suffix: &str) -> String {
    format!("{TOKEN_OPEN}{label}{suffix}{TOKEN_CLOSE}")
}

/// A random handle from the OS CSPRNG (rejection sampling, no modulo bias).
fn random_suffix() -> String {
    let base = SUFFIX_ALPHABET.len();
    // Bytes at or above this are redrawn: 256 is not a multiple of 31, and the
    // first 8 symbols would otherwise be more likely than the rest.
    let zone = (256 / base) * base;
    let mut out = String::with_capacity(SUFFIX_LEN);
    let mut buf = [0u8; SUFFIX_LEN];
    getrandom::getrandom(&mut buf).expect("OS CSPRNG unavailable");
    for byte in buf {
        let mut value = byte as usize;
        while value >= zone {
            let mut next = [0u8; 1];
            getrandom::getrandom(&mut next).expect("OS CSPRNG unavailable");
            value = next[0] as usize;
        }
        out.push(SUFFIX_ALPHABET[value % base] as char);
    }
    out
}

// --- helpers -----------------------------------------------------------------

/// Byte ranges of `⟦…⟧` tokens (inclusive of the brackets).
fn token_regions(text: &str) -> Vec<(usize, usize)> {
    let mut regions = Vec::new();
    let mut open: Option<usize> = None;
    for (index, ch) in text.char_indices() {
        if ch == TOKEN_OPEN {
            open = Some(index);
        } else if ch == TOKEN_CLOSE {
            if let Some(start) = open.take() {
                regions.push((start, index + ch.len_utf8()));
            }
        }
    }
    regions
}

/// 1-based line number of a byte offset.
fn line_of(text: &str, index: usize) -> usize {
    text[..index].bytes().filter(|b| *b == b'\n').count() + 1
}

/// Render the stderr report: counts and line numbers, never values.
pub fn render_report(
    masked: &MaskedText,
    leaks: &[NounLeak],
    registered: &[NounLeak],
    union: Option<&UnionStats>,
) -> String {
    let mut lines = Vec::new();
    let total: usize = masked.counts.values().sum();
    let parts: Vec<String> = masked
        .counts
        .iter()
        .map(|(label, count)| format!("{label} {count}"))
        .collect();
    lines.push(format!("  nouns          {total}  ({})", parts.join(", ")));
    if let Some(union) = union {
        lines.push(format!(
            "  union          tokenizer {}, model {}, new {}, missed_by_model {}",
            union.tokenizer, union.model, union.added, union.missed_by_model
        ));
    }
    for leak in leaks {
        lines.push(format!(
            "  noun survived  line {}  ({})",
            leak.line, leak.label
        ));
    }
    for leak in registered {
        lines.push(format!(
            "  registered     line {}  ({})",
            leak.line, leak.label
        ));
    }
    lines.join("\n")
}

// --- tests -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn masker() -> StructureMasker {
        StructureMasker::new(64, TypeTable::built_in()).expect("embedded dictionary")
    }

    #[test]
    fn proper_nouns_are_masked_and_honorifics_kept() {
        let masker = masker();
        let masked = masker.mask("山田太郎さんに確認します。").unwrap();
        assert!(masked.text.contains("⟦人名"));
        assert!(masked.text.contains("さん"));
        assert!(!masked.text.contains("山田太郎"));
        assert!(masker.noun_leaks(&masked.text).unwrap().is_empty());
    }

    #[test]
    fn predicates_and_demonstratives_survive() {
        let masker = masker();
        let masked = masker
            .mask("山田さんが退院したので、その件を確認します。")
            .unwrap();
        for kept in ["退院", "した", "その", "確認", "します"] {
            assert!(
                masked.text.contains(kept),
                "{kept} was masked: {}",
                masked.text
            );
        }
        assert!(!masked.text.contains("山田"));
    }

    #[test]
    fn place_suffixes_stay_inside_the_token() {
        let masker = masker();
        let masked = masker.mask("東京都港区の取引先に連絡した。").unwrap();
        // One name, one token: no `⟦場所…⟧都⟦場所…⟧区`.
        assert!(!masked.text.contains('都'), "{}", masked.text);
        assert!(!masked.text.contains('区'), "{}", masked.text);
        assert_eq!(
            masked.counts.get("場所").copied(),
            Some(1),
            "{}",
            masked.text
        );
        assert!(masker.noun_leaks(&masked.text).unwrap().is_empty());
    }

    #[test]
    fn every_place_name_keeps_its_own_suffix() {
        let masker = masker();
        let masked = masker.mask("港区と横浜市の話。").unwrap();
        assert_eq!(
            masked.counts.get("場所").copied(),
            Some(2),
            "{}",
            masked.text
        );
        assert!(!masked.text.contains('区'), "{}", masked.text);
        assert!(!masked.text.contains('市'), "{}", masked.text);
        assert!(masker.noun_leaks(&masked.text).unwrap().is_empty());
    }

    #[test]
    fn common_nouns_are_masked() {
        let masker = masker();
        let masked = masker.mask("製品の価格を見直す。").unwrap();
        assert!(masked.text.contains("⟦その他名詞"));
        assert!(!masked.text.contains("製品"));
        assert!(!masked.text.contains("価格"));
        // 見直す is a verb: the frame the analysis needs stays.
        assert!(masked.text.contains("見直す"));
        assert!(masker.noun_leaks(&masked.text).unwrap().is_empty());
    }

    #[test]
    fn numbers_are_masked() {
        let masker = masker();
        let masked = masker.mask("3件の注文があります。").unwrap();
        assert!(masked.text.contains("⟦数"), "{}", masked.text);
    }

    #[test]
    fn the_same_value_gets_one_token() {
        let masker = masker();
        let masked = masker.mask("製品と製品。").unwrap();
        let toks: Vec<&str> = masked
            .text
            .match_indices("⟦")
            .map(|(i, _)| &masked.text[i..])
            .collect();
        assert_eq!(toks.len(), 2);
        let first_end = toks[0].find('⟧').unwrap() + '⟧'.len_utf8();
        assert_eq!(&toks[0][..first_end], &toks[1][..first_end]);
    }

    #[test]
    fn spans_are_deterministic() {
        let masker = masker();
        let text = "東京都新宿区の山田太郎様より連絡がありました。";
        assert_eq!(
            masker.noun_spans(text).unwrap(),
            masker.noun_spans(text).unwrap()
        );
    }

    #[test]
    fn a_skipped_noun_is_reported_not_ignored() {
        let masker = masker();
        // Hand-made output with the noun left bare: the re-parse must see it.
        let leaks = masker.noun_leaks("顧客の要望です。").unwrap();
        assert!(!leaks.is_empty());
    }

    #[test]
    fn the_gate_remasks_a_neighbour_whose_part_of_speech_changed() {
        // Masking the numeral turns 件 from a measure word into a plain noun.
        // The gate masks the neighbour too instead of refusing the run, and the
        // coarsened 数 label is what the token shows.
        let table = TypeTable::from_config(&[], &["数".to_string()]).unwrap();
        let outcome = run("3件の注文", 64, None, table, None).unwrap();
        assert!(!outcome.refused(), "{:?}", outcome.noun_leaks);
        assert!(
            !outcome.masked.text.contains("3件"),
            "{}",
            outcome.masked.text
        );
        assert!(
            !outcome.masked.text.contains('件'),
            "{}",
            outcome.masked.text
        );
        assert!(outcome.masked.text.contains("⟦その他名詞"));
    }

    #[test]
    fn the_report_carries_no_values() {
        let masker = masker();
        let masked = masker.mask("山田太郎さん").unwrap();
        let report = render_report(&masked, &[], &[], None);
        assert!(!report.contains("山田"));
        assert!(report.contains("人名 1"));
    }

    #[test]
    fn handles_are_short_random_strings_not_counts() {
        let masker = masker();
        let masked = masker.mask("山田太郎と鈴木一郎。").unwrap();
        let mut handles = Vec::new();
        for segment in masked.text.split(TOKEN_OPEN).skip(1) {
            let inner = segment.split(TOKEN_CLOSE).next().unwrap();
            let suffix = inner.trim_start_matches("人名");
            assert_eq!(suffix.chars().count(), SUFFIX_LEN, "{inner}");
            assert!(
                suffix.bytes().all(|b| SUFFIX_ALPHABET.contains(&b)),
                "{inner}"
            );
            handles.push(suffix.to_string());
        }
        assert_eq!(handles.len(), 2);
        assert_ne!(handles[0], handles[1]);
        // No hash of the value: two runs over the same text disagree, so a
        // token cannot be matched against a dictionary of candidate values.
        let again = masker.mask("山田太郎と鈴木一郎。").unwrap();
        assert_ne!(masked.text, again.text);
    }

    #[test]
    fn a_registered_term_is_masked_though_its_tokens_are_kept() {
        // 退院 is 名詞,サ変接続: the tokenizer keeps it as part of the
        // predicate frame. A registered term is an exact rule, so it outranks
        // that decision.
        let dictionary = UserDictionary::from_terms(vec![("退院".to_string(), EntityType::Person)]);
        let outcome = run(
            "退院した。",
            64,
            None,
            TypeTable::built_in(),
            Some(&dictionary),
        )
        .unwrap();
        assert!(
            outcome.masked.text.contains("⟦人名"),
            "{}",
            outcome.masked.text
        );
        assert!(
            !outcome.masked.text.contains("退院"),
            "{}",
            outcome.masked.text
        );
        assert!(!outcome.refused());
        assert!(outcome.registered_leaks.is_empty());
    }

    #[test]
    fn a_registered_term_outranks_a_compound_of_kept_classes() {
        // 契約書 = サ変接続 + 接尾: invisible to the tokenizer, and the union
        // layer may not even be configured. Registration must not need it.
        let dictionary = UserDictionary::from_terms(vec![("契約書".to_string(), EntityType::Org)]);
        let outcome = run(
            "契約書を送る",
            64,
            None,
            TypeTable::built_in(),
            Some(&dictionary),
        )
        .unwrap();
        assert!(
            outcome.masked.text.contains("⟦組織"),
            "{}",
            outcome.masked.text
        );
        assert!(
            !outcome.masked.text.contains("契約書"),
            "{}",
            outcome.masked.text
        );
    }

    #[test]
    fn the_registered_gate_finds_a_survivor_by_line() {
        let table = TypeTable::built_in();
        let dictionary =
            UserDictionary::from_terms(vec![("山田太郎".to_string(), EntityType::Person)]);
        assert!(registered_leaks("⟦人名x⟧さんが来た", &dictionary, &table).is_empty());
        let leaks = registered_leaks("一行目は大丈夫\n⟦人名x⟧と山田太郎", &dictionary, &table);
        assert_eq!(leaks.len(), 1, "{leaks:?}");
        assert_eq!(leaks[0].line, 2);
        assert_eq!(leaks[0].label, "人名");
    }

    #[test]
    fn the_registered_gate_sees_a_width_variant() {
        // NFKC: a full-width rendering is the same registered string. A type
        // with no structure label lands on the fallback label, which masks.
        let table = TypeTable::built_in();
        let dictionary =
            UserDictionary::from_terms(vec![("ＡＢＣ".to_string(), EntityType::Secret)]);
        let leaks = registered_leaks("note ABC", &dictionary, &table);
        assert_eq!(leaks.len(), 1, "{leaks:?}");
        assert_eq!(leaks[0].label, "その他名詞");
    }
}

/// Union-layer cases drive the structurer through `sh`, so they only have a
/// user on Unix — same construction as `crate::judge::command`.
#[cfg(all(test, unix))]
mod union_tests {
    use super::*;

    fn structurer(script: &str) -> Structurer {
        Structurer::new(
            vec!["sh".to_string(), "-c".to_string(), script.to_string()],
            5.0,
        )
    }

    #[test]
    fn the_model_adds_a_span_the_tokenizer_kept() {
        // `契約書` is サ変接続 + 接尾: the tokenizer keeps both halves, which is
        // the blind spot the union layer exists for.
        let script = r#"printf '%s' '{"nouns":["契約書"]}'"#;
        let text = "山田太郎様の契約書を確認する";
        let outcome = run(
            text,
            64,
            Some(&structurer(script)),
            TypeTable::built_in(),
            None,
        )
        .unwrap();
        assert!(
            outcome.masked.text.contains("⟦その他名詞"),
            "{}",
            outcome.masked.text
        );
        assert!(!outcome.masked.text.contains("契約書"));
        let stats = outcome.union.expect("union ran");
        assert_eq!(stats.model, 1);
        assert_eq!(stats.added, 1);
        assert!(!outcome.refused());
    }

    #[test]
    fn an_unknown_label_masks_as_a_plain_noun() {
        let script = r#"printf '%s' '{"nouns":[{"surface":"製品","label":"顧客名そのもの"}]}'"#;
        let outcome = run(
            "製品を確認する",
            64,
            Some(&structurer(script)),
            TypeTable::built_in(),
            None,
        )
        .unwrap();
        assert!(outcome.masked.text.contains("⟦その他名詞"));
        assert!(!outcome.masked.text.contains("製品"));
    }

    #[test]
    fn a_configured_structurer_that_fails_refuses_the_run() {
        let error = match run(
            "山田さん",
            64,
            Some(&structurer("exit 1")),
            TypeTable::built_in(),
            None,
        ) {
            Ok(_) => panic!("a failing structurer must refuse the run"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("did not answer"), "{error}");
    }

    #[test]
    fn a_garbage_answer_is_an_error_not_a_silent_pass() {
        let error = match run(
            "山田さん",
            64,
            Some(&structurer("echo not-json")),
            TypeTable::built_in(),
            None,
        ) {
            Ok(_) => panic!("a garbage answer must refuse the run"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("JSON"), "{error}");
    }

    #[test]
    fn disagreement_is_counted_not_hidden() {
        // The model names a span the tokenizer already has: agreement.
        let script = r#"printf '%s' '{"nouns":["山田"]}'"#;
        let outcome = run(
            "山田さんが来た",
            64,
            Some(&structurer(script)),
            TypeTable::built_in(),
            None,
        )
        .unwrap();
        let stats = outcome.union.expect("union ran");
        assert_eq!(stats.tokenizer, 1);
        assert_eq!(stats.model, 1);
        assert_eq!(stats.added, 0);
        assert_eq!(stats.missed_by_model, 0);
    }

    #[test]
    fn a_surface_the_text_does_not_contain_is_ignored() {
        let script = r#"printf '%s' '{"nouns":["存在しない語"]}'"#;
        let outcome = run(
            "山田さんが来た",
            64,
            Some(&structurer(script)),
            TypeTable::built_in(),
            None,
        )
        .unwrap();
        let stats = outcome.union.expect("union ran");
        assert_eq!(stats.added, 0);
        assert_eq!(stats.tokenizer, 1);
    }

    #[test]
    fn an_empty_noun_list_is_a_valid_answer() {
        let script = r#"printf '%s' '{"nouns":[]}'"#;
        let outcome = run(
            "山田さんが来た",
            64,
            Some(&structurer(script)),
            TypeTable::built_in(),
            None,
        )
        .unwrap();
        let stats = outcome.union.expect("union ran");
        assert_eq!(stats.model, 0);
        assert_eq!(stats.missed_by_model, 1);
        assert!(!outcome.refused());
    }
}
