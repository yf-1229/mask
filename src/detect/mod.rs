//! Merged detection pipeline: rules + user dictionary + native name detection.
//!
//! Merge policy (recall-first, one entity per span):
//! 1. A `keep` entry subtracts: an entity whose span lies **entirely** inside a
//!    kept window is dropped, so the term the operator declared harmless stays
//!    visible. Partial overlap keeps the entity (fail-closed): keeping `山田`
//!    never unmasks the `太郎` in `山田太郎`.
//! 2. Longest span wins on overlap.
//! 3. Tie on span -> source priority rule > dict > ner (exact/attested beats model).

pub mod dictionary;
pub mod htmlent;
pub mod json;
pub mod ner;
pub mod rules;
pub mod suspect;
pub mod urlenc;
pub mod view;

use crate::types::{DetectionResult, Entity, Source};

use dictionary::{contained_in, UserDictionary};
use ner::NativeNer;

pub fn detect(
    text: &str,
    dictionary: Option<&UserDictionary>,
    ner: Option<&NativeNer>,
) -> DetectionResult {
    let mut entities: Vec<Entity> = rules::run_rule_detection(text);
    if let Some(dictionary) = dictionary {
        entities.extend(dictionary.scan(text));
    }
    if let Some(ner) = ner {
        entities.extend(ner.scan(text));
    }
    // Notation variants (full-width symbols, homoglyphs, zero-width insertions,
    // separator variants, line-break splits, combining marks) are caught by
    // running the same layers on a normalized view and masking the original
    // span behind each view hit.
    entities.extend(view::scan(text, dictionary, ner));
    DetectionResult::new(text.to_string(), accepted(text, entities, dictionary))
}

/// The accepted set both [`detect`] and [`explain`] report: the per-layer
/// matches with the keep windows subtracted, *then* the overlap merge — in
/// that order, in one function, so the two can never diverge again. The order
/// matters: merge is not monotone under pre-filtering, so subtracting keeps
/// after the merge (as `explain` once did) reports spans that were not masked
/// and omits spans that were.
fn accepted(text: &str, entities: Vec<Entity>, dictionary: Option<&UserDictionary>) -> Vec<Entity> {
    let keeps = keep_spans(text, dictionary);
    let entities = entities
        .into_iter()
        .filter(|entity| !contained_in(&keeps, (entity.start, entity.end)))
        .collect();
    merge(entities)
}

/// One detected span plus the layer/rule that accepted it.
///
/// `--explain` prints this. Reasons are fixed labels, not the matched text:
/// the text itself is already in the caller's hands, and a report without it
/// stays safe to paste into an issue.
#[derive(Clone, Debug, PartialEq)]
pub struct Explanation {
    pub entity: Entity,
    pub reason: &'static str,
}

/// Detection with reasons attached, in the same order and with the same spans
/// as [`detect`]. Adds no behaviour: the accepted set is [`accepted`], the same
/// function `detect` uses, over the same per-layer matches; this only attaches
/// the accepting layer's label to each survivor.
pub fn explain(
    text: &str,
    dictionary: Option<&UserDictionary>,
    ner: Option<&NativeNer>,
) -> Vec<Explanation> {
    let mut raw: Vec<(Entity, &'static str)> = rules::run_rule_detection_explained(text);
    if let Some(dictionary) = dictionary {
        raw.extend(
            dictionary
                .scan(text)
                .into_iter()
                .map(|entity| (entity, "dictionary (user-attested)")),
        );
    }
    if let Some(ner) = ner {
        raw.extend(ner.scan_explained(text));
    }
    raw.extend(view::scan_explained(text, dictionary, ner));

    let entities: Vec<Entity> = raw.iter().map(|(entity, _)| entity.clone()).collect();
    accepted(text, entities, dictionary)
        .into_iter()
        .map(|entity| {
            let reason = raw
                .iter()
                .find(|(candidate, _)| {
                    candidate.start == entity.start
                        && candidate.end == entity.end
                        && candidate.source == entity.source
                })
                .map_or("merged span", |(_, reason)| *reason);
            Explanation { entity, reason }
        })
        .collect()
}

/// The windows a `keep` entry protects in `text` (empty without a dictionary).
fn keep_spans(text: &str, dictionary: Option<&UserDictionary>) -> Vec<(usize, usize)> {
    dictionary.map_or_else(Vec::new, |dictionary| dictionary.keep_spans(text))
}

/// Drop overlapping entities, preferring longer spans then source priority.
pub fn merge(entities: Vec<Entity>) -> Vec<Entity> {
    let mut ordered = entities;
    ordered.sort_by(|a, b| {
        b.char_len()
            .cmp(&a.char_len())
            .then_with(|| b.source.priority().cmp(&a.source.priority()))
            .then_with(|| a.start.cmp(&b.start))
    });
    let mut kept: Vec<Entity> = Vec::new();
    for ent in ordered {
        if kept.iter().any(|k| ent.overlaps(k)) {
            continue;
        }
        kept.push(ent);
    }
    kept.sort_by_key(|e| e.start);
    kept
}

/// Convenience: source priority value (rule > dict > ner).
pub fn source_priority(source: Source) -> u8 {
    source.priority()
}
