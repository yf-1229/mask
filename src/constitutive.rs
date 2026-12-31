//! Constitutive masking mode (`mask constitutive <a|b|f|auto>`).
//!
//! Language-agnostic, deny-by-default masking: everything that is not an
//! ASCII whitespace byte is content, and every maximal content run becomes
//! one opaque token. The guarantee is constitutive — by construction the
//! output can only contain allowlisted whitespace plus token markers, so a
//! sensitive value that contains any content character never survives in the
//! clear. Over-masking is accepted; a miss is not.
//!
//! Modes:
//! - `a`: UTF-8 text. Invalid UTF-8 is refused (fail-closed, no output).
//! - `b`: raw bytes. Invalid UTF-8 is masked like any other content.
//! - `f`: structured data (JSON / CSV / TSV / logfmt). Every literal — keys
//!   included — becomes a token; only syntax characters survive. Unparseable
//!   input falls back to `a` (or `b` for invalid UTF-8).
//! - `auto`: `b` on invalid UTF-8, else `f` when the input parses as a known
//!   structured format, else `a`.
//!
//! Token identity is exact-match only (no NFKC folding): the same byte string
//! always gets the same token, and a different spelling is a different token,
//! so restoring the mapping reproduces the input byte-for-byte. Token ids come
//! from a per-run CSPRNG-drawn pool, so ids carry no positional meaning.
//!
//! Known limits (pinned in tests, documented in README): a value made of
//! allowlisted whitespace alone survives as-is, and the positions of the
//! whitespace (and hence token count / repetition) still leak structure.
//!
//! This mode is one-way at the CLI level, like `mask structure`: the mapping
//! lives only in this process. The core API returns it so a caller can restore
//! and verify the round trip.

use std::collections::HashMap;

/// Default distinct-token capacity for constitutive mode. The generic session
/// capacity (256) is for entity detection; replacing *all* content needs far
/// more, so this mode has its own default and leaves the other modes alone.
pub const DEFAULT_CAPACITY: u32 = 65_536;
/// Hard upper bound for `--capacity`. Larger values are refused fail-closed.
pub const MAX_CAPACITY: u64 = 1_000_000;

const TOKEN_OPEN: char = '⟦';
const TOKEN_CLOSE: char = '⟧';

/// The four ASCII whitespace bytes that survive masking.
const fn is_allow_ws_byte(b: u8) -> bool {
    matches!(b, 0x09 | 0x0A | 0x0D | 0x20)
}

/// Char-level twin of [`is_allow_ws_byte`].
const fn is_allow_ws_char(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r' | ' ')
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    A,
    B,
    F,
    Auto,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "a" => Some(Mode::A),
            "b" => Some(Mode::B),
            "f" => Some(Mode::F),
            "auto" => Some(Mode::Auto),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::A => "a",
            Mode::B => "b",
            Mode::F => "f",
            Mode::Auto => "auto",
        }
    }
}

/// Which masking path produced an output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    A,
    B,
    F(Format),
}

impl Path {
    pub fn as_str(self) -> &'static str {
        match self {
            Path::A => "a",
            Path::B => "b",
            Path::F(Format::Json) => "f/json",
            Path::F(Format::Csv) => "f/csv",
            Path::F(Format::Tsv) => "f/tsv",
            Path::F(Format::Logfmt) => "f/logfmt",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Json,
    Csv,
    Tsv,
    Logfmt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Mode `a` (or an `f`/`auto` path that needs text) got invalid UTF-8.
    InvalidUtf8,
    /// More distinct content runs than the capacity allows.
    CapacityExceeded { capacity: u32 },
    /// `--capacity` value out of the accepted range.
    InvalidCapacity(u64),
    /// The output failed its pre-write invariant check. Nothing is written.
    VerifyFailed,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidUtf8 => {
                write!(
                    f,
                    "input is not valid UTF-8 (mode requires text; use mode b or auto)"
                )
            }
            Error::CapacityExceeded { capacity } => write!(
                f,
                "distinct token count exceeded capacity {capacity}; raise --capacity"
            ),
            Error::InvalidCapacity(n) => {
                write!(f, "invalid --capacity {n}: must be 1..={MAX_CAPACITY}")
            }
            Error::VerifyFailed => {
                write!(f, "output invariant check failed; nothing was written")
            }
        }
    }
}

impl std::error::Error for Error {}

/// Result of one constitutive run: the masked bytes plus the token→content
/// mapping (kept in-process; the CLI is one-way).
#[derive(Clone, Debug)]
pub struct Output {
    pub output: Vec<u8>,
    /// (token, original content bytes) in first-appearance order of the runs.
    pub mapping: Vec<(String, Vec<u8>)>,
    pub path: Path,
}

/// Validate a `--capacity` value.
pub fn check_capacity(n: u64) -> Result<u32, Error> {
    if n == 0 || n > MAX_CAPACITY {
        return Err(Error::InvalidCapacity(n));
    }
    Ok(n as u32)
}

/// Token issuer: exact-match bindings from a per-run CSPRNG id pool, so token
/// ids reveal neither first-appearance order nor anything else positional.
/// Ids are drawn lazily — one Fisher-Yates step per issued id — so startup
/// costs zero CSPRNG calls instead of one per pool slot.
struct Issuer {
    pool: Vec<u32>,
    /// Count of undrawn ids, which occupy `pool[..remaining]`.
    remaining: usize,
    capacity: u32,
    by_key: HashMap<Vec<u8>, u32>,
    mapping: Vec<(String, Vec<u8>)>,
}

impl Issuer {
    fn new(capacity: u32) -> Self {
        Issuer {
            pool: (1..=capacity).collect(),
            remaining: capacity as usize,
            capacity,
            by_key: HashMap::new(),
            mapping: Vec::new(),
        }
    }

    /// Draw one unused id. A single Fisher-Yates step on the undrawn prefix
    /// makes the drawn sequence a uniform random permutation prefix — the same
    /// distribution as shuffling the whole pool up front, but O(1) CSPRNG
    /// calls per id. `None` when the pool is exhausted (fail-closed).
    fn draw(&mut self) -> Option<u32> {
        let last = self.remaining.checked_sub(1)?;
        let j = secure_random_below((last + 1) as u64) as usize;
        self.pool.swap(j, last);
        self.remaining = last;
        Some(self.pool[last])
    }

    /// Token for `key`, creating a binding on first sight.
    fn assign(&mut self, label: char, key: &[u8]) -> Result<String, Error> {
        if let Some(&id) = self.by_key.get(key) {
            return Ok(token_string(label, id));
        }
        let Some(id) = self.draw() else {
            return Err(Error::CapacityExceeded {
                capacity: self.capacity,
            });
        };
        let token = token_string(label, id);
        self.by_key.insert(key.to_vec(), id);
        self.mapping.push((token.clone(), key.to_vec()));
        Ok(token)
    }

    /// Like [`Issuer::assign`], but for JSON bare literals (numbers / true /
    /// false / null) that are emitted as the *quoted* token `"⟦V<n>⟧"`. The
    /// identity key is scoped so a bare literal never collides with a string
    /// whose inner text is identical, and the mapping records the emitted
    /// (quote-wrapped) form with the original content, so restore reproduces
    /// the bare literal exactly.
    fn assign_quoted(&mut self, label: char, key: &[u8]) -> Result<String, Error> {
        let mut scoped = Vec::with_capacity(key.len() + 1);
        scoped.push(0x00); // scope marker: bare JSON literal, not a string inner
        scoped.extend_from_slice(key);
        if let Some(&id) = self.by_key.get(&scoped) {
            return Ok(token_string(label, id));
        }
        let token = self.assign(label, &scoped)?;
        let entry = self.mapping.last_mut().expect("just assigned");
        entry.0 = format!("\"{token}\"");
        entry.1 = key.to_vec();
        Ok(token)
    }
}

fn token_string(label: char, id: u32) -> String {
    format!("{TOKEN_OPEN}{label}{id}{TOKEN_CLOSE}")
}

/// Is `s` exactly one issued token shape `⟦<label><digits>⟧`?
fn is_token_shape(s: &str, label: char) -> bool {
    let inner = s
        .strip_prefix(TOKEN_OPEN)
        .and_then(|rest| rest.strip_suffix(TOKEN_CLOSE));
    let Some(inner) = inner else { return false };
    let Some(digits) = inner.strip_prefix(label) else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

// --- mode A / B ---------------------------------------------------------------

/// Mode A: UTF-8 required; maximal runs of non-whitespace chars → `⟦T<n>⟧`.
fn mask_a(input: &str, capacity: u32) -> Result<Output, Error> {
    let mut issuer = Issuer::new(capacity);
    let mut out = String::with_capacity(input.len());
    let mut run = String::new();
    for ch in input.chars() {
        if is_allow_ws_char(ch) {
            flush_run(&mut run, 'T', &mut issuer, &mut out)?;
            out.push(ch);
        } else {
            run.push(ch);
        }
    }
    flush_run(&mut run, 'T', &mut issuer, &mut out)?;
    let output = out.into_bytes();
    verify_ab(&output, 'T')?;
    Ok(Output {
        output,
        mapping: issuer.mapping,
        path: Path::A,
    })
}

fn flush_run(
    run: &mut String,
    label: char,
    issuer: &mut Issuer,
    out: &mut String,
) -> Result<(), Error> {
    if run.is_empty() {
        return Ok(());
    }
    let token = issuer.assign(label, run.as_bytes())?;
    out.push_str(&token);
    run.clear();
    Ok(())
}

/// Mode B: raw bytes; maximal runs of non-allowlisted bytes → `⟦B<n>⟧`.
fn mask_b(input: &[u8], capacity: u32) -> Result<Output, Error> {
    let mut issuer = Issuer::new(capacity);
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut run: Vec<u8> = Vec::new();
    for &b in input {
        if is_allow_ws_byte(b) {
            flush_run_b(&mut run, &mut issuer, &mut out)?;
            out.push(b);
        } else {
            run.push(b);
        }
    }
    flush_run_b(&mut run, &mut issuer, &mut out)?;
    verify_ab(&out, 'B')?;
    Ok(Output {
        output: out,
        mapping: issuer.mapping,
        path: Path::B,
    })
}

fn flush_run_b(run: &mut Vec<u8>, issuer: &mut Issuer, out: &mut Vec<u8>) -> Result<(), Error> {
    if run.is_empty() {
        return Ok(());
    }
    let token = issuer.assign('B', run)?;
    out.extend_from_slice(token.as_bytes());
    run.clear();
    Ok(())
}

/// Pre-write invariant for A/B: the output is allowlisted whitespace plus
/// `⟦<label><digits>⟧` markers and nothing else.
fn verify_ab(output: &[u8], label: char) -> Result<(), Error> {
    let text = std::str::from_utf8(output).map_err(|_| Error::VerifyFailed)?;
    let mut rest = text;
    while !rest.is_empty() {
        let first = rest.chars().next().expect("non-empty");
        if is_allow_ws_char(first) {
            rest = &rest[first.len_utf8()..];
            continue;
        }
        let close = rest.find(TOKEN_CLOSE).ok_or(Error::VerifyFailed)?;
        let end = close + TOKEN_CLOSE.len_utf8();
        let candidate = &rest[..end];
        if !rest.starts_with(TOKEN_OPEN) || !is_token_shape(candidate, label) {
            return Err(Error::VerifyFailed);
        }
        rest = &rest[end..];
    }
    Ok(())
}

// --- mode F: structured literals ----------------------------------------------

/// Detect a structured format conservatively. `None` means "not certainly a
/// known format" and the caller falls back to mode A.
fn detect_format(text: &str) -> Option<Format> {
    // JSON only when the *whole* input is one JSON value.
    if serde_json::from_str::<serde_json::Value>(text).is_ok() {
        return Some(Format::Json);
    }
    if looks_like_logfmt(text) {
        return Some(Format::Logfmt);
    }
    if delimited_format(text, b',').is_some() {
        return Some(Format::Csv);
    }
    if delimited_format(text, b'\t').is_some() {
        return Some(Format::Tsv);
    }
    None
}

/// logfmt when more than half of the non-empty lines are `key=...` shaped.
fn looks_like_logfmt(text: &str) -> bool {
    let non_empty: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if non_empty.is_empty() {
        return false;
    }
    let matching = non_empty
        .iter()
        .filter(|line| {
            line.find('=')
                .is_some_and(|eq| eq > 0 && !line[..eq].contains(char::is_whitespace))
        })
        .count();
    matching * 2 > non_empty.len()
}

/// CSV/TSV only when the input parses as multiple records with a uniform,
/// non-trivial field count (>= 2 columns). A single line or a ragged file is
/// not "certainly CSV" and falls back to mode A.
fn delimited_format(text: &str, delimiter: u8) -> Option<()> {
    let records = parse_delimited(text, delimiter).ok()?;
    if records.len() < 2 {
        return None;
    }
    let width = records[0].len();
    if width < 2 {
        return None;
    }
    if records.iter().all(|r| r.len() == width) {
        Some(())
    } else {
        None
    }
}

/// One parsed field: raw inner bytes plus whether it was quoted.
struct Field {
    inner: Vec<u8>,
    quoted: bool,
}

/// Minimal RFC4180-style parser: quoted fields may contain the delimiter,
/// newlines and `""` escapes. Used for both detection and masking so the two
/// can never disagree.
fn parse_delimited(text: &str, delimiter: u8) -> Result<Vec<Vec<Field>>, ()> {
    let bytes = text.as_bytes();
    let mut records: Vec<Vec<Field>> = Vec::new();
    let mut record: Vec<Field> = Vec::new();
    let mut field = Vec::new();
    let mut quoted = false;
    let mut in_quotes = false;
    let mut i = 0;
    let mut any = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    field.push(b'"');
                    i += 2;
                    continue;
                }
                in_quotes = false;
                quoted = true;
                i += 1;
                continue;
            }
            field.push(b);
            i += 1;
            continue;
        }
        match b {
            b'"' if field.is_empty() && !quoted => {
                in_quotes = true;
                quoted = true;
                any = true;
                i += 1;
            }
            b if b == delimiter => {
                record.push(Field {
                    inner: std::mem::take(&mut field),
                    quoted,
                });
                quoted = false;
                any = true;
                i += 1;
            }
            b'\n' => {
                record.push(Field {
                    inner: std::mem::take(&mut field),
                    quoted,
                });
                quoted = false;
                records.push(std::mem::take(&mut record));
                any = true;
                i += 1;
            }
            b'\r' if i + 1 < bytes.len() && bytes[i + 1] == b'\n' => {
                record.push(Field {
                    inner: std::mem::take(&mut field),
                    quoted,
                });
                quoted = false;
                records.push(std::mem::take(&mut record));
                any = true;
                i += 2;
            }
            _ => {
                field.push(b);
                any = true;
                i += 1;
            }
        }
    }
    if any || !field.is_empty() || !record.is_empty() {
        record.push(Field {
            inner: field,
            quoted,
        });
        records.push(record);
    }
    // A trailing empty record produced by a final newline is not a record.
    if records
        .last()
        .is_some_and(|r| r.len() == 1 && r[0].inner.is_empty() && !r[0].quoted)
    {
        records.pop();
    }
    Ok(records)
}

/// Mode F on already-validated UTF-8 text. Falls back to A when no known
/// format is certainly detected.
fn mask_f_text(text: &str, capacity: u32) -> Result<Output, Error> {
    match detect_format(text) {
        Some(format) => mask_structured(text, format, capacity),
        None => {
            let mut out = mask_a(text, capacity)?;
            out.path = Path::A; // fallback, reported via the caller's note
            Ok(out)
        }
    }
}

fn mask_structured(text: &str, format: Format, capacity: u32) -> Result<Output, Error> {
    match format {
        Format::Json => mask_json(text, capacity),
        Format::Csv => mask_delimited(text, b',', capacity),
        Format::Tsv => mask_delimited(text, b'\t', capacity),
        Format::Logfmt => mask_logfmt(text, capacity),
    }
}

/// JSON: syntax chars and whitespace survive; every string's raw inner
/// (escapes included) becomes `⟦V<n>⟧` inside the quotes, and numbers /
/// true / false / null become the *quoted* token `"⟦V<n>⟧"` so the output
/// still parses as JSON. Empty strings carry no information and stay `""`.
fn mask_json(text: &str, capacity: u32) -> Result<Output, Error> {
    let bytes = text.as_bytes();
    let mut issuer = Issuer::new(capacity);
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\n' | b'\r' | b'{' | b'}' | b'[' | b']' | b',' | b':' => {
                out.push(b);
                i += 1;
            }
            b'"' => {
                let start = i + 1;
                let mut j = start;
                loop {
                    if j >= bytes.len() {
                        return Err(Error::VerifyFailed); // input was validated as JSON
                    }
                    match bytes[j] {
                        b'\\' => j += 2,
                        b'"' => break,
                        _ => j += 1,
                    }
                }
                let inner = &bytes[start..j];
                out.push(b'"');
                if !inner.is_empty() {
                    let token = issuer.assign('V', inner)?;
                    out.extend_from_slice(token.as_bytes());
                }
                out.push(b'"');
                i = j + 1;
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                while i < bytes.len()
                    && matches!(bytes[i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
                {
                    i += 1;
                }
                let raw = &bytes[start..i];
                let token = issuer.assign_quoted('V', raw)?;
                out.push(b'"');
                out.extend_from_slice(token.as_bytes());
                out.push(b'"');
            }
            b't' | b'f' | b'n' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                let raw = &bytes[start..i];
                let token = issuer.assign_quoted('V', raw)?;
                out.push(b'"');
                out.extend_from_slice(token.as_bytes());
                out.push(b'"');
            }
            _ => return Err(Error::VerifyFailed),
        }
    }
    verify_json(&out)?;
    Ok(Output {
        output: out,
        mapping: issuer.mapping,
        path: Path::F(Format::Json),
    })
}

/// Verify no literal plaintext remains: output must still be JSON in which
/// every string is empty or a `⟦V<n>⟧` token and no bare number/literal
/// survives.
fn verify_json(output: &[u8]) -> Result<(), Error> {
    let text = std::str::from_utf8(output).map_err(|_| Error::VerifyFailed)?;
    if serde_json::from_str::<serde_json::Value>(text).is_err() {
        return Err(Error::VerifyFailed);
    }
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i + 1;
                let mut j = start;
                loop {
                    if j >= bytes.len() {
                        return Err(Error::VerifyFailed);
                    }
                    match bytes[j] {
                        b'\\' => j += 2,
                        b'"' => break,
                        _ => j += 1,
                    }
                }
                let inner = &text[start..j];
                if !inner.is_empty() && !is_token_shape(inner, 'V') {
                    return Err(Error::VerifyFailed);
                }
                i = j + 1;
            }
            b'-' | b'0'..=b'9' | b't' | b'f' | b'n' => return Err(Error::VerifyFailed),
            _ => i += 1,
        }
    }
    Ok(())
}

/// CSV/TSV: delimiters, quotes and record structure survive; every non-empty
/// cell (header included) becomes `⟦V<n>⟧`, quoted cells keep their quotes.
fn mask_delimited(text: &str, delimiter: u8, capacity: u32) -> Result<Output, Error> {
    // Re-walk the raw text so original quoting and line endings are preserved
    // exactly; each non-empty cell's raw inner bytes become one token.
    let bytes = text.as_bytes();
    let mut rebuilt: Vec<u8> = Vec::with_capacity(text.len());
    let mut issuer = Issuer::new(capacity);
    let mut i = 0;
    let mut in_quotes = false;
    let mut quoted = false;
    let mut field_bytes: Vec<u8> = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    field_bytes.push(b'"');
                    i += 2;
                    continue;
                }
                in_quotes = false;
                i += 1;
                continue;
            }
            field_bytes.push(b);
            i += 1;
            continue;
        }
        match b {
            b'"' if field_bytes.is_empty() && !quoted => {
                // quotes are re-emitted by flush_b around the token
                in_quotes = true;
                quoted = true;
                i += 1;
            }
            b if b == delimiter => {
                flush_b(&mut rebuilt, &mut field_bytes, quoted, &mut issuer)?;
                quoted = false;
                rebuilt.push(b);
                i += 1;
            }
            b'\n' => {
                flush_b(&mut rebuilt, &mut field_bytes, quoted, &mut issuer)?;
                quoted = false;
                rebuilt.push(b'\n');
                i += 1;
            }
            b'\r' if i + 1 < bytes.len() && bytes[i + 1] == b'\n' => {
                flush_b(&mut rebuilt, &mut field_bytes, quoted, &mut issuer)?;
                quoted = false;
                rebuilt.push(b'\r');
                rebuilt.push(b'\n');
                i += 2;
            }
            _ => {
                field_bytes.push(b);
                i += 1;
            }
        }
    }
    flush_b(&mut rebuilt, &mut field_bytes, quoted, &mut issuer)?;
    verify_delimited(&rebuilt, delimiter)?;
    Ok(Output {
        output: rebuilt,
        mapping: issuer.mapping,
        path: Path::F(if delimiter == b',' {
            Format::Csv
        } else {
            Format::Tsv
        }),
    })
}

fn flush_b(
    out: &mut Vec<u8>,
    field: &mut Vec<u8>,
    quoted: bool,
    issuer: &mut Issuer,
) -> Result<(), Error> {
    if field.is_empty() && !quoted {
        return Ok(());
    }
    if quoted {
        out.push(b'"');
    }
    let token = issuer.assign('V', field)?;
    out.extend_from_slice(token.as_bytes());
    if quoted {
        out.push(b'"');
    }
    field.clear();
    Ok(())
}

/// Verify: every non-empty cell of the output is a `⟦V<n>⟧` token.
fn verify_delimited(output: &[u8], delimiter: u8) -> Result<(), Error> {
    let text = std::str::from_utf8(output).map_err(|_| Error::VerifyFailed)?;
    let records = parse_delimited(text, delimiter).map_err(|_| Error::VerifyFailed)?;
    for record in &records {
        for field in record {
            if field.inner.is_empty() && !field.quoted {
                continue;
            }
            let inner = std::str::from_utf8(&field.inner).map_err(|_| Error::VerifyFailed)?;
            if !is_token_shape(inner, 'V') {
                return Err(Error::VerifyFailed);
            }
        }
    }
    Ok(())
}

/// logfmt: `key=value` pairs; both sides become tokens, `=` and the
/// whitespace between pairs survive, quoted values keep their quotes, empty
/// values stay. A line that is not `key=...` shaped is masked whole
/// (fail-closed).
fn mask_logfmt(text: &str, capacity: u32) -> Result<Output, Error> {
    let mut issuer = Issuer::new(capacity);
    let mut out: Vec<u8> = Vec::with_capacity(text.len());
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
            out.push(b);
            i += 1;
            continue;
        }
        // one whitespace-delimited word; a value that opens with `"` runs to
        // its closing quote so quoted spaces stay inside one token
        let start = i;
        while i < bytes.len() && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        if let Some(eq_rel) = text[start..i].find('=') {
            let eq = start + eq_rel;
            if eq + 1 < bytes.len() && bytes[eq + 1] == b'"' {
                // quoted value: extend the word past the closing quote
                let value_start = eq + 2;
                let mut j = value_start;
                while j < bytes.len() && bytes[j] != b'"' {
                    j += 1;
                }
                if j < bytes.len() {
                    i = j + 1;
                }
            }
        }
        let word = &text[start..i];
        if let Some(eq) = word.find('=') {
            let (key, value) = word.split_at(eq);
            let value = &value[1..];
            if key.is_empty() {
                let token = issuer.assign('V', word.as_bytes())?;
                out.extend_from_slice(token.as_bytes());
                continue;
            }
            let key_token = issuer.assign('V', key.as_bytes())?;
            out.extend_from_slice(key_token.as_bytes());
            out.push(b'=');
            if value.is_empty() {
                // empty value carries no information
            } else if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
                out.push(b'"');
                let token = issuer.assign('V', &value.as_bytes()[1..value.len() - 1])?;
                out.extend_from_slice(token.as_bytes());
                out.push(b'"');
            } else {
                let token = issuer.assign('V', value.as_bytes())?;
                out.extend_from_slice(token.as_bytes());
            }
        } else {
            let token = issuer.assign('V', word.as_bytes())?;
            out.extend_from_slice(token.as_bytes());
        }
    }
    verify_logfmt(&out)?;
    Ok(Output {
        output: out,
        mapping: issuer.mapping,
        path: Path::F(Format::Logfmt),
    })
}

fn verify_logfmt(output: &[u8]) -> Result<(), Error> {
    let text = std::str::from_utf8(output).map_err(|_| Error::VerifyFailed)?;
    for line in text.lines() {
        let mut rest = line;
        while !rest.is_empty() {
            let trimmed = rest.trim_start_matches([' ', '\t']);
            if trimmed.is_empty() {
                break;
            }
            rest = trimmed;
            let end = rest.find([' ', '\t']).unwrap_or(rest.len());
            let word = &rest[..end];
            rest = &rest[end..];
            if let Some(eq) = word.find('=') {
                let key = &word[..eq];
                let value = &word[eq + 1..];
                if !key.is_empty() && !is_token_shape(key, 'V') {
                    return Err(Error::VerifyFailed);
                }
                let value = value
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(value);
                if !value.is_empty() && !is_token_shape(value, 'V') {
                    return Err(Error::VerifyFailed);
                }
            } else if !is_token_shape(word, 'V') {
                return Err(Error::VerifyFailed);
            }
        }
    }
    Ok(())
}

// --- entry points ---------------------------------------------------------------

/// Run one constitutive pass over `input` (raw stdin bytes).
pub fn run(mode: Mode, input: &[u8], capacity: u32) -> Result<Output, Error> {
    match mode {
        Mode::A => {
            let text = std::str::from_utf8(input).map_err(|_| Error::InvalidUtf8)?;
            mask_a(text, capacity)
        }
        Mode::B => mask_b(input, capacity),
        Mode::F => match std::str::from_utf8(input) {
            Err(_) => mask_b(input, capacity), // invalid UTF-8 falls back to B
            Ok(text) => mask_f_text(text, capacity),
        },
        Mode::Auto => match std::str::from_utf8(input) {
            Err(_) => mask_b(input, capacity),
            Ok(text) => match detect_format(text) {
                Some(format) => mask_structured(text, format, capacity),
                None => mask_a(text, capacity),
            },
        },
    }
}

/// Restore an output back to the original input using the mapping. Exact
/// match only: the round trip is byte-for-byte (content may be arbitrary
/// bytes, so the result is assembled as bytes). A mapping key wrapped in
/// double quotes (as emitted for JSON number/bool/null literals) matches
/// the quote-wrapped token in the output and consumes the added quotes, so
/// even those round-trip exactly.
pub fn restore(output: &[u8], mapping: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut bytes: Vec<u8> = Vec::with_capacity(output.len());
    let text = String::from_utf8_lossy(output);
    let mut rest = text.as_ref();
    while !rest.is_empty() {
        // quote-wrapped token emitted by the masker (JSON bare literals)
        if rest.starts_with('"') && rest[1..].starts_with(TOKEN_OPEN) {
            if let Some(close) = rest[1..].find(TOKEN_CLOSE) {
                let end = 1 + close + TOKEN_CLOSE.len_utf8() + 1; // opening quote + token + closing quote
                let candidate = &rest[..end];
                if let Some((_, content)) = mapping.iter().find(|(t, _)| t == candidate) {
                    bytes.extend_from_slice(content);
                    rest = &rest[end..];
                    continue;
                }
            }
        }
        if rest.starts_with(TOKEN_OPEN) {
            if let Some(close) = rest.find(TOKEN_CLOSE) {
                let end = close + TOKEN_CLOSE.len_utf8();
                let candidate = &rest[..end];
                if let Some((_, content)) = mapping.iter().find(|(t, _)| t == candidate) {
                    bytes.extend_from_slice(content);
                    rest = &rest[candidate.len()..];
                    continue;
                }
            }
        }
        let ch = rest.chars().next().expect("non-empty");
        bytes.extend_from_slice(ch.encode_utf8(&mut [0u8; 4]).as_bytes());
        rest = &rest[ch.len_utf8()..];
    }
    bytes
}

/// Uniform random value in `0..bound` from the OS CSPRNG (rejection sampling,
/// no modulo bias). Called once per issued id, not once per pool slot.
fn secure_random_below(bound: u64) -> u64 {
    debug_assert!(bound > 0);
    let zone = u64::MAX - (u64::MAX % bound);
    loop {
        let mut buf = [0u8; 8];
        getrandom::getrandom(&mut buf).expect("OS CSPRNG unavailable");
        let value = u64::from_le_bytes(buf);
        if value < zone {
            return value % bound;
        }
    }
}
