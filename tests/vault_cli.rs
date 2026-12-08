//! The vault workflow end to end: mask a tree, seal the mapping, restore the
//! text — and the contracts around each step.
//!
//! The passphrase prompt is a terminal-only path by design, so the round trip
//! is driven through the library (where the passphrase is an argument) and the
//! CLI is exercised for the contracts it can prove without a TTY: the JSON
//! indicator line `mask-guard` parses, the help, and the refusals.

mod common;

use mask::detect::dictionary::UserDictionary;
use mask::export::{export_tree, ExportOptions};
use mask::replace::{ImportStatus, PseudonymMap};
use mask::session::Session;
use mask::types::EntityType;
use mask::vault::{Vault, VaultRecord};

fn binary() -> std::process::Command {
    std::process::Command::new(env!("CARGO_BIN_EXE_mask"))
}

/// `mask export` then `mask restore`, with the vault standing in for the
/// human: what was masked comes back, and nothing else does.
#[test]
fn the_round_trip_restores_through_the_vault() {
    let root = common::temp_dir("vault-roundtrip");
    let src = root.join("raw");
    let dst = root.join("work");
    std::fs::create_dir_all(&src).unwrap();
    let original = "顧客: 山田太郎\n電話: 090-1234-5678\n";
    std::fs::write(src.join("notes.txt"), original).unwrap();

    let passphrase = "correct horse battery staple";
    let vault = Vault::at(root.join("vault"));
    vault.create(Some(passphrase)).expect("creates the vault");

    let mut session = Session::new(
        UserDictionary::from_terms(vec![("山田太郎".to_string(), EntityType::Person)]),
        true,
    );
    let report = export_tree(&mut session, &src, &dst, &ExportOptions::default()).expect("exports");
    assert_eq!(report.masked.len(), 1);

    // The export records its mapping in the vault (what `mask export` does).
    let table = mask::vault::VaultTable {
        records: session
            .pseudonyms
            .export_records()
            .into_iter()
            .map(|record| VaultRecord {
                token: record.token,
                value: record.value,
                occurrences: record.occurrences,
            })
            .collect(),
    };
    vault
        .save(Some(passphrase), &table)
        .expect("saves the mapping");

    // The working copy carries pseudonyms only.
    let masked = std::fs::read_to_string(dst.join("notes.txt")).unwrap();
    assert!(!masked.contains("山田太郎"), "{masked}");
    assert!(!masked.contains("090-1234-5678"), "{masked}");

    // Restore, the way `mask restore` does: open the vault, rebuild the map,
    // resolve the masked text.
    let opened = vault.open(Some(passphrase)).expect("opens the vault");
    let mut map = PseudonymMap::with_capacity(opened.records.len().max(1) as u32);
    for record in &opened.records {
        assert_ne!(
            map.import_record(&record.token, &record.value, record.occurrences),
            ImportStatus::Invalid
        );
    }
    let restored = mask::restore::restore(&masked, &map);
    assert_eq!(restored.text, original);

    // And the vault is sealed: the passphrase is the only way in.
    assert!(vault.open(Some("not the passphrase")).is_err());
}

#[test]
fn originals_survive_a_round_trip_and_the_plaintext_stays() {
    let root = common::temp_dir("vault-originals");
    let src = root.join("raw");
    std::fs::create_dir_all(&src).unwrap();
    let original = "山田太郎 090-1234-5678\n";
    std::fs::write(src.join("list.txt"), original).unwrap();

    let passphrase = "another long passphrase";
    let vault = Vault::at(root.join("vault"));
    // The shape `mask setup --vault --import` uses: the passphrase opens the
    // unlock window once, and the operations after it ask for nothing.
    vault.unlock(passphrase).expect("unlocks");
    vault.create(None).expect("creates");

    let entries = vault.import_originals(None, &src).expect("imports");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path, "list.txt");

    let bytes = vault.open_original(None, "list.txt").expect("opens");
    assert_eq!(String::from_utf8(bytes).unwrap(), original);
    // A copy, never a move: removing the plaintext is the human's call.
    assert!(src.join("list.txt").is_file());
}

#[test]
fn check_json_is_one_line_of_counts() {
    let root = common::temp_dir("vault-check-json");
    let output = binary()
        .current_dir(&root)
        .args(["check", "--json", "call 090-1234-5678"])
        .output()
        .expect("runs");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("⟦"), "{stdout}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let line = stderr.lines().next().unwrap_or_default();
    let parsed: serde_json::Value = serde_json::from_str(line).expect("one JSON line");
    assert_eq!(parsed["entities"], 1, "{line}");
    assert!(parsed["by_type"].is_object(), "{line}");
    assert!(parsed["suspicions"].is_number(), "{line}");
    // The contract mask-guard relies on: no raw value in the machine line.
    assert!(!line.contains("090-1234-5678"), "{line}");
}

#[test]
fn help_lists_the_vault_workflow() {
    let output = binary().arg("--help").output().expect("runs");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("restore"), "{text}");
    assert!(text.contains("setup"), "{text}");
}
