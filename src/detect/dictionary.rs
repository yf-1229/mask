//! User-attested dictionary detection layer.
//!
//! The dictionary holds known pseudonyms/real names discovered during
//! operation (detection misses registered by the operator). Entries match by
//! the crate's value identity — NFKC, the same identity binding and the output
//! gate use — so a half-width katakana or full-width ASCII rendering of a
//! registered term is the same term. Highest trust after rules.
//!
//! A term carries a [`TermKind`]: `person` (mask it) or `keep` (this string is
//! *not* sensitive — leave it visible). The keep direction is a claim the
//! operator writes, never something detection can promote itself, and it
//! subtracts only the spans it fully covers ([`contained_in`]).
//!
//! Three properties keep the file trustworthy, not just the match:
//!
//! - [`UserDictionary::parse_report`] reports what could not be used as counts
//!   and line numbers only — never values — so `mask dict check` can fail on a
//!   typo instead of silently shrinking recall.
//! - [`UserDictionary::merge_additive`] is the reload rule for an embedder that
//!   keeps a table alive across edits: additions and type changes apply,
//!   removals wait for a restart, so a reload cannot be used to quiet detection.
//!   The CLI needs no reload — it reads the file once, when a command starts.
//! - [`append_or_update`] is the one writer: it validates the term, preserves
//!   comments and line endings, and replaces the file atomically so a reader
//!   never sees half a line.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use unicode_normalization::UnicodeNormalization;

use crate::normalize::normalize_key;
use crate::types::{Entity, EntityType, Source, BAND_EXACT};

/// What a registered term asks for when it matches.
///
/// The dictionary has two directions, and they are the same edit away from each
/// other: `person` says *mask this*, `keep` says *leave this visible* (the
/// operator asserts the string is not sensitive — a product name, a public role
/// title, a word their name detector keeps mistaking for a person). Keeping one
/// is therefore a claim written by a human and read by the masker, never
/// something the detector can promote itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TermKind {
    /// Mask the term as this entity type.
    Entity(EntityType),
    /// Leave the term visible.
    Keep,
}

impl TermKind {
    /// The literal `keep` in the TSV's second column.
    pub const KEEP: &'static str = "keep";

    /// Parse the second TSV column. `keep` is a reserved word, so no entity
    /// type can shadow it and no keep can be read as an entity.
    pub fn from_name(value: &str) -> Option<TermKind> {
        if value == Self::KEEP {
            return Some(TermKind::Keep);
        }
        EntityType::from_name(value).map(TermKind::Entity)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            TermKind::Entity(kind) => kind.as_str(),
            TermKind::Keep => Self::KEEP,
        }
    }

    pub fn is_keep(&self) -> bool {
        matches!(self, TermKind::Keep)
    }

    /// The entity type this term is masked as; `None` for a keep.
    pub fn entity(&self) -> Option<EntityType> {
        match self {
            TermKind::Entity(kind) => Some(*kind),
            TermKind::Keep => None,
        }
    }
}

impl From<EntityType> for TermKind {
    fn from(kind: EntityType) -> Self {
        TermKind::Entity(kind)
    }
}

impl fmt::Display for TermKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Longest-match dictionary of known sensitive terms.
#[derive(Clone, Debug, Default)]
pub struct UserDictionary {
    /// Sorted longest-first so "山田太郎" wins over "山田".
    terms: Vec<(String, TermKind)>,
}

/// What one parse of a TSV document could not use. Values never appear here:
/// only counts and 1-based line numbers, so a report can be logged or shown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParseReport {
    pub terms: usize,
    pub skipped: usize,
    pub skipped_lines: Vec<usize>,
}

/// What an additive reload changed relative to the in-memory table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergeReport {
    pub added: usize,
    pub updated: usize,
    /// Kept in memory although the file no longer lists them (restart clears).
    pub kept: usize,
    pub terms: usize,
}

impl MergeReport {
    pub fn changed(self) -> bool {
        self.added + self.updated > 0
    }
}

/// What [`append_or_update`] did to the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddOutcome {
    Added,
    Updated { from: Option<TermKind> },
    Unchanged,
}

/// Validate a term before it can reach the TSV. Returns the trimmed term.
///
/// The rules are the file format's, not a policy: a tab would split the line
/// into the wrong columns, a newline would forge a second entry, and a leading
/// `#` would turn the entry into a comment that the next load skips.
pub fn validate_term(term: &str) -> Result<&str, &'static str> {
    let term = term.trim();
    if term.is_empty() {
        return Err("term is empty");
    }
    if term.chars().any(|c| matches!(c, '\t' | '\n' | '\r')) {
        return Err("term must not contain tabs or newlines");
    }
    if term.starts_with('#') {
        return Err("term must not start with '#' (that line is a comment)");
    }
    if term.chars().count() > 256 {
        return Err("term is longer than 256 characters");
    }
    Ok(term)
}

impl UserDictionary {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_terms<I, K>(terms: I) -> Self
    where
        I: IntoIterator<Item = (String, K)>,
        K: Into<TermKind>,
    {
        let mut dict = UserDictionary { terms: Vec::new() };
        for (term, kind) in terms {
            dict.insert(term, kind.into());
        }
        dict
    }

    fn sort(&mut self) {
        // longest first so "山田太郎" is tried before "山田"
        self.terms
            .sort_by_key(|(term, _)| std::cmp::Reverse(term.chars().count()));
    }

    fn insert(&mut self, term: String, kind: TermKind) {
        if term.is_empty() {
            return;
        }
        if let Some(slot) = self.terms.iter_mut().find(|(t, _)| *t == term) {
            slot.1 = kind;
        } else {
            self.terms.push((term, kind));
        }
        self.sort();
    }

    pub fn add(&mut self, term: &str, kind: impl Into<TermKind>) {
        self.insert(term.to_string(), kind.into());
    }

    /// Register a term the operator says is *not* sensitive.
    pub fn add_keep(&mut self, term: &str) {
        self.insert(term.to_string(), TermKind::Keep);
    }

    /// Load TSV lines: `<term>\t<type>`. A missing file yields an empty
    /// dictionary (same as the reference implementation).
    /// Read the file. A path the config names but that does not exist is an
    /// error, not an empty dictionary: running without the operator's terms
    /// would quietly mask less than they set up, and that is the failure this
    /// project refuses to make silent.
    pub fn load(path: impl AsRef<Path>) -> io::Result<Self> {
        let path: PathBuf = path.as_ref().to_path_buf();
        let text = std::fs::read_to_string(&path)?;
        Ok(Self::parse(&text))
    }

    /// Parse TSV content; blank lines and `#` comments are ignored, unknown
    /// types are skipped.
    pub fn parse(text: &str) -> Self {
        Self::parse_report(text).0
    }

    /// Parse TSV content and report what was skipped (counts and line numbers).
    pub fn parse_report(text: &str) -> (Self, ParseReport) {
        // A byte-order mark is common when the file came from a spreadsheet;
        // it belongs to the file, not to the first term.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut merged: HashMap<String, TermKind> = HashMap::new();
        let mut report = ParseReport::default();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split('\t');
            let term = parts.next().unwrap_or("").trim();
            let kind = parts.next().and_then(TermKind::from_name);
            match kind {
                Some(kind) if !term.is_empty() => {
                    merged.insert(term.to_string(), kind);
                }
                _ => {
                    report.skipped += 1;
                    report.skipped_lines.push(index + 1);
                }
            }
        }
        let terms: Vec<(String, TermKind)> = merged.into_iter().collect();
        let mut dict = UserDictionary { terms };
        dict.sort();
        report.terms = dict.terms.len();
        (dict, report)
    }

    /// Merge a freshly loaded file into this dictionary, additively.
    ///
    /// New terms and changed types apply; terms that vanished from the file are
    /// kept so that a live reload can never reduce coverage — removal is a
    /// restart decision, made by a human who knows the mapping table will be
    /// cleared too.
    pub fn merge_additive(&mut self, newer: &UserDictionary) -> MergeReport {
        let mut report = MergeReport::default();
        let current: HashMap<&str, TermKind> = self
            .terms
            .iter()
            .map(|(term, kind)| (term.as_str(), *kind))
            .collect();
        let incoming: HashSet<&str> = newer.terms.iter().map(|(term, _)| term.as_str()).collect();

        let mut additions: Vec<(String, TermKind)> = Vec::new();
        let mut updates: Vec<(String, TermKind)> = Vec::new();
        for (term, kind) in &newer.terms {
            match current.get(term.as_str()) {
                None => additions.push((term.clone(), *kind)),
                Some(existing) if existing != kind => updates.push((term.clone(), *kind)),
                Some(_) => {}
            }
        }
        drop(current);
        report.kept = self
            .terms
            .iter()
            .filter(|(term, _)| !incoming.contains(term.as_str()))
            .count();
        drop(incoming);

        report.added = additions.len();
        report.updated = updates.len();
        for (term, kind) in additions {
            self.terms.push((term, kind));
        }
        for (term, kind) in updates {
            if let Some(slot) = self.terms.iter_mut().find(|(t, _)| *t == term) {
                slot.1 = kind;
            }
        }
        if report.changed() {
            self.sort();
        }
        report.terms = self.terms.len();
        report
    }

    /// Registered kind for an exact term, if any.
    pub fn get(&self, term: &str) -> Option<TermKind> {
        self.terms
            .iter()
            .find(|(t, _)| t == term)
            .map(|(_, kind)| *kind)
    }

    /// Every term and its kind (length-ordered; sort for display if needed).
    pub fn entries(&self) -> impl Iterator<Item = (&str, TermKind)> {
        self.terms.iter().map(|(term, kind)| (term.as_str(), *kind))
    }

    /// Number of registered terms (indicator surface; contents stay put).
    pub fn size(&self) -> usize {
        self.terms.len()
    }

    pub fn is_empty(&self) -> bool {
        self.terms.is_empty()
    }

    /// Every occurrence of a registered *masking* term in `text`.
    ///
    /// Keeps produce nothing here: a keep is not a detection, it is permission
    /// to stay visible, and it is applied afterwards by [`UserDictionary::keep_spans`].
    pub fn scan(&self, text: &str) -> Vec<Entity> {
        let mut found: Vec<Entity> = Vec::new();
        for (start, end, kind) in self.find_spans(text) {
            let Some(kind) = kind.entity() else {
                continue;
            };
            found.push(Entity::new(
                kind,
                start,
                end,
                text[start..end].to_string(),
                BAND_EXACT,
                Source::Dict,
            ));
        }
        found
    }

    /// The spans a `keep` entry protects, longest term first, non-overlapping.
    ///
    /// A keep span is a *window*, not a mask: the bytes stay in the output. It
    /// is what the masker subtracts from its own decisions, so it must be as
    /// narrow as the operator wrote it. Two keeps that overlap resolve the same
    /// way the mask direction does — the longer term wins — so a keep of
    /// `山田` inside a keep of `山田太郎` never splits the longer window.
    pub fn keep_spans(&self, text: &str) -> Vec<(usize, usize)> {
        self.find_spans(text)
            .into_iter()
            .filter(|(_, _, kind)| kind.is_keep())
            .map(|(start, end, _)| (start, end))
            .collect()
    }

    /// Occurrences of every term in `text`, longest term first, no overlap.
    ///
    /// Matching shares the crate's NFKC value identity with binding
    /// (`PseudonymMap::assign`) and the output gate: the text is folded
    /// cluster by cluster — each folded character keeps the byte range of the
    /// original text it came from, the technique `structure`'s `nfkc_locate`
    /// uses — and each term is folded the same way, so a width variant of a
    /// registered term is found at the bytes the text actually has. A match
    /// that begins or ends inside one cluster's folding covers that whole
    /// cluster: over-masking, the fail-closed direction.
    fn find_spans(&self, text: &str) -> Vec<(usize, usize, TermKind)> {
        let (folded, map) = fold_with_offsets(text);
        // Byte offset of every character in `folded`, to map a match back.
        let offsets: Vec<usize> = folded.char_indices().map(|(index, _)| index).collect();

        let mut found: Vec<(usize, usize, TermKind)> = Vec::new();
        let mut taken: Vec<(usize, usize)> = Vec::new();

        // Longest folded term first, so the longest rendering wins the window. On
        // a folded tie — two spellings NFKC folds to one string — the masking
        // direction wins over a keep: contradictory entries read fail-closed.
        let mut terms: Vec<(TermKind, String)> = self
            .terms
            .iter()
            .map(|(term, kind)| (*kind, normalize_key(term)))
            .collect();
        terms.sort_by(|a, b| {
            b.1.chars()
                .count()
                .cmp(&a.1.chars().count())
                .then_with(|| a.0.is_keep().cmp(&b.0.is_keep()))
        });

        for (kind, needle) in &terms {
            // NFKC folds some characters to nothing (a soft hyphen), so a
            // registered term can fold to an empty needle; it matches nothing.
            if needle.is_empty() {
                continue;
            }
            let needle_chars = needle.chars().count();
            let mut from = 0usize;
            while from < folded.len() {
                let Some(position) = folded[from..].find(needle.as_str()) else {
                    break;
                };
                let at = from + position;
                // A UTF-8 match starts on a character boundary; map it back to the
                // original bytes through the folding map.
                let start_char = offsets.partition_point(|&offset| offset <= at) - 1;
                let end_char = start_char + needle_chars;
                let (Some(&(start, _)), Some(&(_, end))) =
                    (map.get(start_char), map.get(end_char - 1))
                else {
                    break;
                };
                let span = (start, end);
                if !taken.iter().any(|&(s, e)| s < span.1 && span.0 < e) {
                    taken.push(span);
                    found.push((span.0, span.1, *kind));
                }
                // One character past the match start, so a term can match again
                // inside its own previous occurrence ("aa" in "aaa").
                from = offsets.get(start_char + 1).copied().unwrap_or(folded.len());
            }
        }
        found.sort_by_key(|(start, _, _)| *start);
        found
    }
}

/// NFKC-fold `text`, keeping for every folded character the byte range of the
/// original text it came from (the technique `structure`'s `nfkc_locate`
/// uses, extended to characters that compose across a character boundary).
///
/// Characters are folded one cluster at a time: a character that composes or
/// reorders with the cluster before it — a half-width voiced sound mark
/// (`ﾊﾞ` folds to `バ`, not `ハ` + a loose mark), a Hangul jamo, a combining
/// mark — is folded together with that cluster, so the folded text is the
/// same string `normalize_key` produces for the whole text and a width
/// variant of a registered term is found in any of its renderings.
fn fold_with_offsets(text: &str) -> (String, Vec<(usize, usize)>) {
    // (original string, its folding, original byte range)
    let mut clusters: Vec<(String, String, (usize, usize))> = Vec::new();
    for (index, ch) in text.char_indices() {
        let end = index + ch.len_utf8();
        let piece: String = ch.to_string().nfkc().collect();
        let interacts = match clusters.last() {
            Some((orig, folded, _)) => {
                let mut combined = orig.clone();
                combined.push(ch);
                normalize_key(&combined) != format!("{folded}{piece}")
            }
            None => false,
        };
        if interacts {
            let (orig, folded, range) = clusters.last_mut().expect("checked above");
            orig.push(ch);
            *folded = normalize_key(orig);
            range.1 = end;
        } else {
            clusters.push((ch.to_string(), piece, (index, end)));
        }
    }
    let mut folded = String::new();
    let mut map = Vec::new();
    for (_, cluster, range) in &clusters {
        for ch in cluster.chars() {
            folded.push(ch);
            map.push(*range);
        }
    }
    (folded, map)
}

/// True when `span` lies entirely inside one of `regions`.
///
/// Containment, not overlap, is the precedence rule: a keep may only suppress a
/// decision it fully covers. Half-overlapping decisions stay decisions, which is
/// the fail-closed direction — `山田` kept never unmasks the `太郎` inside
/// `山田太郎`.
pub fn contained_in(regions: &[(usize, usize)], span: (usize, usize)) -> bool {
    regions
        .iter()
        .any(|&(start, end)| start <= span.0 && span.1 <= end)
}

/// Add a term to `path`, or correct its type in place. Creates the file when
/// missing.
///
/// The rewrite is atomic (temp file in the same directory, then rename) and
/// keeps comments, unrelated lines and their line endings: an editing typo
/// cannot leave a reader with a truncated dictionary.
pub fn append_or_update(
    path: &Path,
    term: &str,
    kind: impl Into<TermKind>,
) -> io::Result<AddOutcome> {
    let kind: TermKind = kind.into();
    let term = validate_term(term)
        .map_err(|reason| io::Error::new(io::ErrorKind::InvalidInput, reason))?;
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error),
    };
    // Keep a spreadsheet's byte-order mark, but do not let it hide the first
    // term from the duplicate check.
    let (bom, existing) = match existing.strip_prefix('\u{feff}') {
        Some(rest) => ("\u{feff}", rest),
        None => ("", existing.as_str()),
    };
    let canonical = format!("{term}\t{kind}");
    let eol = if existing.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let mut matched = false;
    let mut changed = false;
    let mut first_from: Option<TermKind> = None;
    let mut out = String::with_capacity(bom.len() + existing.len() + canonical.len() + 2);
    out.push_str(bom);
    for line in existing.split_inclusive('\n') {
        let body = line.strip_suffix('\n').unwrap_or(line);
        let body = body.strip_suffix('\r').unwrap_or(body);
        let trimmed = body.trim();
        let is_entry = !trimmed.is_empty() && !trimmed.starts_with('#');
        let first = body.split('\t').next().unwrap_or("").trim();
        if is_entry && first == term {
            let from = body.split('\t').nth(1).and_then(TermKind::from_name);
            if !matched {
                matched = true;
                first_from = from;
            }
            changed |= from != Some(kind);
            // Duplicate lines for the same term are folded onto one type too.
            let ending = &line[body.len()..];
            out.push_str(&canonical);
            out.push_str(ending);
        } else {
            out.push_str(line);
        }
    }
    let outcome = if !matched {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push_str(eol);
        }
        out.push_str(&canonical);
        out.push_str(eol);
        AddOutcome::Added
    } else if changed {
        AddOutcome::Updated { from: first_from }
    } else {
        AddOutcome::Unchanged
    };
    write_atomic(path, &out)?;
    Ok(outcome)
}

/// Replace `path` with `text` atomically (same directory, temp file + rename).
///
/// The dictionary holds the operator's cleartext terms, so the rewrite follows
/// the same rules as the rest of the crate's private writers: a random leaf
/// created exclusively (no pre-existing entry and no planted symlink can be
/// opened), the mode applied to the created handle and then proven, the temp
/// removed on every error path, and a symlinked dictionary refused instead of
/// silently replaced.
fn write_atomic(path: &Path, text: &str) -> io::Result<()> {
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "dictionary path has no file name",
        )
    })?;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the dictionary path is a symlink; name its target instead",
            ));
        }
    }
    // A dictionary the operator made 0600 stays 0600 across a rewrite; a new one
    // is created 0600 (it holds real names). The mode comes from the existing
    // file's metadata, read through lstat semantics above. Only the Unix open
    // below takes a mode, so the mode is only computed there.
    #[cfg(unix)]
    let mode = std::fs::metadata(path)
        .map(|metadata| {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode() & 0o777
        })
        .unwrap_or(0o600);
    let mut collided = 0u32;
    let (temp, mut file) = loop {
        let candidate = parent.join(format!(
            ".{}.{}.tmp",
            name.to_string_lossy(),
            crate::replace::random_hex(8)
        ));
        let mut options = std::fs::OpenOptions::new();
        // Exclusive creation is the whole guard: nothing at that name is opened
        // or followed, so there is no temp path to pre-occupy.
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        match options.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && collided < 16 => {
                collided += 1;
            }
            Err(error) => return Err(error),
        }
    };
    let written = (|| -> io::Result<()> {
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // fchmod on this very handle, then prove it.
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            let actual = file.metadata()?.permissions().mode() & 0o777;
            if actual != mode {
                return Err(io::Error::other(format!(
                    "refusing to commit a dictionary with mode {actual:o}"
                )));
            }
        }
        Ok(())
    })();
    drop(file);
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    Ok(())
}

/// Convenience: build a dictionary from an iterator of `(term, type name)`,
/// where the type name may also be `keep`.
pub fn from_named_terms<I, S>(terms: I) -> UserDictionary
where
    I: IntoIterator<Item = (S, S)>,
    S: AsRef<str>,
{
    let map: HashMap<String, TermKind> = terms
        .into_iter()
        .filter_map(|(term, kind)| {
            TermKind::from_name(kind.as_ref()).map(|k| (term.as_ref().to_string(), k))
        })
        .collect();
    UserDictionary::from_terms(map)
}
