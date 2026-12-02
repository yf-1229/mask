//! Deviation test for the design tokens copied into the static site.
//!
//! Canonical values live in yf-1229/branchead: `series/tokens.css`
//! <https://github.com/yf-1229/branchead/blob/main/series/tokens.css> and
//! `series/DESIGN.md`. The site is self-contained (strict CSP in
//! `site/_headers`), so each page copies the token values inline instead of
//! linking a stylesheet. This test fails when a color outside the series list
//! appears under `site/`.
//!
//! Adding a color means: branchead `tokens.css` / `DESIGN.md` first, then the
//! page copy, then `APPROVED` here.

use std::fs;
use std::path::{Path, PathBuf};

/// Approved colors as lowercase `rrggbb` (no `#`).
///
/// - Every light and dark token from `series/tokens.css`.
/// - `fafafa`: the primary filled button's label in `series/DESIGN.md`
///   ("Primary Filled Button"), also the inline SVG favicon bar.
///
/// mask uses no data colors (DESIGN.md「データ色」); none are listed.
const APPROVED: &[&str] = &[
    // series/tokens.css — light
    "f5f5f5", // --bh-canvas
    "ffffff", // --bh-paper
    "fafafa", // --bh-surface-alt / filled-button label
    "0a0a0a", // --bh-ink
    "171717", // --bh-ink-soft
    "737373", // --bh-mid
    "e5e5e5", // --bh-hairline
    "e7000b", // --bh-ember
    // series/tokens.css — dark (mask is light-only; approved so a future copy
    // does not trip the test)
    "1f1f1f", // --bh-surface-alt
    "ededed", // --bh-ink-soft
    "a3a3a3", // --bh-mid
];

#[test]
fn site_colors_are_series_tokens() {
    let site = Path::new(env!("CARGO_MANIFEST_DIR")).join("site");
    let mut files = Vec::new();
    html_files(&site, &mut files);
    assert!(!files.is_empty(), "no HTML under {}", site.display());

    let mut bad = Vec::new();
    for file in &files {
        let text = fs::read_to_string(file).expect("read site HTML");
        // CSS comments document the mapping (and the legacy values); they are
        // not applied style, so scan the code with comments blanked out.
        let code = strip_css_comments(&text);
        scan(file, &code, &mut bad);
    }

    assert!(
        bad.is_empty(),
        "colors outside the branchead series allowlist:\n{}\n\n\
         Canonical values: https://github.com/yf-1229/branchead/blob/main/series/tokens.css\n\
         Add the color to branchead first, then to the page copy and APPROVED.",
        bad.join("\n")
    );
}

fn html_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            html_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "html") {
            out.push(path);
        }
    }
}

/// Report every `#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa` literal, including the
/// `%23…` form used in `data:` URIs, that is not in `APPROVED`.
fn scan(path: &Path, text: &str, bad: &mut Vec<String>) {
    let bytes = text.as_bytes();
    let mut line = 1;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        let start = if bytes[i] == b'#' {
            i + 1
        } else if bytes[i..].starts_with(b"%23") {
            i + 3
        } else {
            i += 1;
            continue;
        };
        let mut end = start;
        while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
            end += 1;
        }
        match end - start {
            3 | 4 | 6 | 8 => {
                let hex = &text[start..end];
                if !APPROVED.contains(&expand(hex).as_str()) {
                    bad.push(format!("{}:{line}: #{hex}", path.display()));
                }
                i = end;
            }
            // Not a color literal; keep looking after the marker.
            _ => i = start,
        }
    }
}

/// Replace `/* … */` spans with spaces, keeping newlines so line numbers stay
/// accurate. Comments are not rendered and may name legacy values.
fn strip_css_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find("*/") {
            Some(end) => {
                out.extend(
                    after[..end + 2]
                        .chars()
                        .map(|c| if c == '\n' { '\n' } else { ' ' }),
                );
                rest = &after[end + 2..];
            }
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn expand(hex: &str) -> String {
    let hex = hex.to_ascii_lowercase();
    if hex.len() == 3 || hex.len() == 4 {
        hex.chars().flat_map(|c| [c, c]).collect()
    } else {
        hex
    }
}
