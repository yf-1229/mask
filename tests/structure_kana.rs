#![cfg(feature = "structure")]
//! The kana gate's failure set, pinned.
//!
//! A kana string survives the gate only when it decomposes completely into
//! `KEEP_KANA` spellings. The strings that do are the gate's blind spot — grammar
//! and names are the same bytes there (`ののか` is both) — so the set is
//! enumerated instead of guessed at, and this snapshot makes any change to it
//! visible in a diff.
//!
//! Regenerate after a deliberate list change:
//!
//! ```text
//! MASK_KANA_SNAPSHOT_WRITE=1 cargo test --features structure --test structure_kana
//! ```

use mask::structure::kana;

fn failure_set(max_len: usize) -> Vec<String> {
    let alphabet: Vec<char> = ('\u{3041}'..='\u{3096}').collect();
    let mut out = Vec::new();
    fn walk(prefix: &mut String, alphabet: &[char], left: usize, out: &mut Vec<String>) {
        if !prefix.is_empty() && kana::is_kept(prefix) {
            out.push(prefix.clone());
        }
        if left == 0 {
            return;
        }
        for &c in alphabet {
            prefix.push(c);
            walk(prefix, alphabet, left - 1, out);
            prefix.pop();
        }
    }
    walk(&mut String::new(), &alphabet, max_len, &mut out);
    out
}

const SNAPSHOT: &str = include_str!("structure/kana_snapshot.txt");

#[test]
fn the_failure_set_matches_the_snapshot() {
    let current = failure_set(2).join("\n");
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/structure/kana_snapshot.txt"
    );
    if std::env::var_os("MASK_KANA_SNAPSHOT_WRITE").is_some() {
        std::fs::write(path, format!("{current}\n")).expect("cannot write the snapshot");
    }
    assert_eq!(
        SNAPSHOT.trim_end(),
        current.trim_end(),
        "the failure set changed; review it and regenerate with MASK_KANA_SNAPSHOT_WRITE=1"
    );
}

#[test]
fn the_failure_set_is_only_function_words() {
    // Every entry must decompose into the keep list — that is what makes it
    // fail-shaped rather than a masked string.
    for entry in SNAPSHOT.lines().filter(|line| !line.is_empty()) {
        assert!(kana::is_kept(entry), "{entry} is not decomposable");
    }
    // The shape the gate exists for: a three-character name spelled only in
    // function words is grammar-identical, which is why the family is
    // enumerated rather than guessed at. (The snapshot walks up to two
    // characters; `the_failure_set_leaves_a_name_shaped_hole` names the case.)
    assert!(kana::is_kept("ののか"));
}
