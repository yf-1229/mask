//! Top-level pipeline facade: detect -> judge -> mask (and, from a vault,
//! restore -> audit).

use crate::detect::suspect::{self, Suspicion};
use crate::detect::{detect, dictionary::UserDictionary, merge, ner::NativeNer, view};
use crate::judge::{Adjudicator, JudgeStats};
use crate::replace::{mask_text, PseudonymMap, SessionFull, DEFAULT_SESSION_CAPACITY};
use crate::restore::{audit_output, restore, RestoreResult};
use crate::types::DetectionResult;

/// One pseudonymization session: shared mapping table + detector config.
///
/// Everything here is process-local. A CLI run *is* the session, so the table
/// lives exactly as long as the command: nothing can leave it, and nothing can
/// restore a quick mask after the process exits. The vault is the entrance that
/// keeps the way back.
#[derive(Debug)]
pub struct Session {
    pub pseudonyms: PseudonymMap,
    pub dictionary: UserDictionary,
    ner: Option<NativeNer>,
    /// The local judge and the human, in that order, for spans the detectors
    /// could not vouch for. Absent judges mean "mask and report".
    adjudicator: Adjudicator,
}

impl Session {
    pub fn new(dictionary: UserDictionary, use_ner: bool) -> Self {
        Self::with_capacity(dictionary, use_ner, DEFAULT_SESSION_CAPACITY)
    }

    /// A session whose pseudonym table holds at most `capacity` entities.
    pub fn with_capacity(dictionary: UserDictionary, use_ner: bool, capacity: u32) -> Self {
        Session {
            pseudonyms: PseudonymMap::with_capacity(capacity),
            dictionary,
            ner: if use_ner {
                Some(NativeNer::new())
            } else {
                None
            },
            adjudicator: Adjudicator::conservative(),
        }
    }

    /// Install the judge and the confirmer this run should use.
    pub fn with_adjudicator(mut self, adjudicator: Adjudicator) -> Self {
        self.adjudicator = adjudicator;
        self
    }

    /// What judging did so far: counts only, for the report.
    pub fn judge_stats(&self) -> JudgeStats {
        self.adjudicator.stats()
    }

    /// Detect and mask. `Err(SessionFull)` when this session has no id left
    /// for a new entity; already-bound values keep their tokens.
    pub fn masked(&mut self, text: &str) -> Result<(String, DetectionResult), SessionFull> {
        let mut result = detect(text, Some(&self.dictionary), self.ner.as_ref());
        result.entities = self.adjudicator.adjudicate(text, result.entities);
        let masked = mask_text(&result, &mut self.pseudonyms)?;
        Ok((masked, result))
    }

    /// Mask what the detectors could not vouch for, as well as what they found.
    ///
    /// The entrances a human points at their own data — the shell entrance, the
    /// file audit and the export — use this: an unmasked name-shaped run before
    /// an honorific, or a string too random to be prose, gets a pseudonym rather
    /// than a report nobody reads in time. The suspicions are returned so the
    /// report can name their lines and never their values.
    ///
    /// Over-masking is the failure this chooses on purpose: it shows up in the
    /// report, while a miss does not show up at all.
    pub fn masked_conservatively(
        &mut self,
        text: &str,
    ) -> Result<(String, DetectionResult, Vec<Suspicion>), SessionFull> {
        let mut result = detect(text, Some(&self.dictionary), self.ner.as_ref());
        let mut suspicions = suspect::scan(text, &result);
        // The same scan on the normalized view: a key-shaped string broken by
        // zero-width characters or a name split by a line break is invisible
        // to the raw-text scan, which stops the run at the invisible char.
        // Spans come back in original-text coordinates, so the report lines
        // and the replacement slicing see one coordinate system.
        suspicions.extend(view::suspect_scan(
            text,
            Some(&self.dictionary),
            self.ner.as_ref(),
        ));
        suspicions.sort_by_key(|suspicion| (suspicion.start, suspicion.end));
        // The raw and view scans can flag the same span; report it once.
        suspicions.dedup_by_key(|suspicion| (suspicion.start, suspicion.end, suspicion.kind));
        if !suspicions.is_empty() {
            // The suspect layer checks each span only against *detected*
            // entities, never against the suspicions already found, so stacked
            // honorifics hand over overlapping spans ('丼丼君様' produced (0,6)
            // and (0,9)) that used to panic the replacement slicing. Re-run the
            // same overlap merge `detect` uses over the new spans before
            // extending: detect's accepted set is untouched (a suspicion never
            // overlaps it), and the suspicions cannot overlap each other or
            // anything else after this.
            result
                .entities
                .extend(merge(suspect::entities(text, &suspicions)));
            result
                .entities
                .sort_by_key(|entity| (entity.start, entity.end));
        }
        result.entities = self.adjudicator.adjudicate(text, result.entities);
        let masked = mask_text(&result, &mut self.pseudonyms)?;
        Ok((masked, result, suspicions))
    }

    /// Resolve pseudonyms back to real values in `llm_output` and audit what was
    /// left unresolved. The text comes from wherever the human sent it; mask has
    /// no opinion about that any more.
    pub fn unmasked(&self, llm_output: &str) -> RestoreResult {
        let mut restored = restore(llm_output, &self.pseudonyms);
        restored
            .warnings
            .extend(audit_output(llm_output, &restored.text, &self.pseudonyms));
        restored
    }

    /// Same detection as [`Self::masked`], with the accepting rule per span.
    /// Read-only: it cannot change the mapping table, and it does not ask the
    /// judge (the report is about the layers, not about their verdicts).
    pub fn explain(&self, text: &str) -> Vec<crate::detect::Explanation> {
        crate::detect::explain(text, Some(&self.dictionary), self.ner.as_ref())
    }

    pub fn ner_enabled(&self) -> bool {
        self.ner.is_some()
    }
}
