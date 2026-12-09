//! The vault workflow end to end: mask a tree, seal the mapping, restore the
//! text — and the contracts around each step.
//!
//! The passphrase prompt is a terminal-only path by design, so the round trip
//! is driven through the library (where the passphrase is an argument) and the
//! CLI is exercised for the contracts it can prove without a TTY: the JSON
//! indicator line `mask-guard` parses, the help, and the refusals.

mod common;

use std::path::Path;

use mask::detect::dictionary::UserDictionary;
use mask::export::{export_tree, ExportOptions};
use mask::replace::{ImportStatus, PseudonymMap};
use mask::session::Session;
use mask::types::EntityType;
use mask::vault::{Vault, VaultRecord};

fn binary() -> std::process::Command {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_mask"));
    // An empty config: the machine's own file is never what a test reads.
    command.env("MASK_CONFIG", isolated_config());
    command
}

/// An empty config, written once per test process.
fn isolated_config() -> std::path::PathBuf {
    static CONFIG: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut path = std::env::temp_dir();
            path.push(format!("mask-vault-cli-{}.toml", std::process::id()));
            std::fs::write(&path, "").expect("write config");
            path
        })
        .clone()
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

/// The operator's own term list: which name a tree contains is the only
/// difference between two exports here.
fn dictionary() -> UserDictionary {
    UserDictionary::from_terms(vec![
        ("山田太郎".to_string(), EntityType::Person),
        ("鈴木一郎".to_string(), EntityType::Person),
        ("佐藤次郎".to_string(), EntityType::Person),
    ])
}

/// The sequence `mask export` runs — seed a session from the vault's table, mask
/// the tree, merge the result back — in the library, where a test can drive it
/// without a terminal. The table is the vault's table: what `mask restore`
/// rebuilds its map from.
fn export_against(
    table: &mut mask::vault::VaultTable,
    src: &Path,
    dst: &Path,
) -> mask::export::ExportReport {
    let mut session = Session::new(dictionary(), false);
    // The fix under test: the id pool is the vault's, not a fresh shuffle.
    mask::export::bind_against_vault(&mut session, table).expect("the vault's ids are imported");
    let report = export_tree(&mut session, src, dst, &ExportOptions::default()).expect("exports");
    mask::export::merge_into_vault(table, &session).expect("a token clash would fail the export");
    report
}

/// Resolve masked text the way `mask restore` does: rebuild the map from the
/// vault's records only.
fn restore_against(table: &mask::vault::VaultTable, masked: &str) -> String {
    let mut map = PseudonymMap::with_capacity(table.records.len().max(1) as u32);
    for record in &table.records {
        assert_ne!(
            map.import_record(&record.token, &record.value, record.occurrences),
            ImportStatus::Invalid
        );
    }
    let restored = mask::restore::restore(masked, &map);
    assert!(
        restored.unresolved_tokens.is_empty(),
        "every token must be in the vault: {:?}",
        restored.unresolved_tokens
    );
    restored.text
}

fn write_tree(root: &Path, name: &str, text: &str) -> std::path::PathBuf {
    let src = root.join(name);
    std::fs::create_dir_all(&src).expect("mkdir");
    std::fs::write(src.join("notes.txt"), text).expect("write");
    src
}

/// Two exports over one vault's table: each working copy restores to *its own*
/// value.
///
/// Before ids were allocated against the vault, the second export drew from a
/// fresh shuffle, so it could hand an already-bound id to a different person;
/// the merge then kept the older value while the copy on disk carried the new
/// one. A restore emitted the other person's real value, exit 0, no unresolved
/// token — the one failure the vault workflow exists to prevent.
#[test]
fn two_exports_over_one_vault_each_restore_to_their_own_value() {
    let root = common::temp_dir("vault-two-people");
    let mut table = mask::vault::VaultTable::default();

    let first_src = write_tree(&root, "raw-first", "顧客: 山田太郎\n");
    export_against(&mut table, &first_src, &root.join("work-first"));
    let second_src = write_tree(&root, "raw-second", "顧客: 鈴木一郎\n");
    export_against(&mut table, &second_src, &root.join("work-second"));

    let first_masked = std::fs::read_to_string(root.join("work-first/notes.txt")).unwrap();
    let second_masked = std::fs::read_to_string(root.join("work-second/notes.txt")).unwrap();
    assert!(!first_masked.contains("山田太郎"), "{first_masked}");
    assert!(!second_masked.contains("鈴木一郎"), "{second_masked}");
    // Two people, two tokens: the second export never reuses the first's id.
    assert_ne!(
        first_masked, second_masked,
        "{first_masked} / {second_masked}"
    );

    // Each working copy resolves to its own subject — not to the other's.
    assert_eq!(restore_against(&table, &first_masked), "顧客: 山田太郎\n");
    assert_eq!(restore_against(&table, &second_masked), "顧客: 鈴木一郎\n");
}

/// The pool the export draws from is the vault's: with every id but one bound,
/// the next value takes the *free* id, and the value after that fails the export
/// instead of reusing a bound one.
#[test]
fn an_export_takes_its_ids_from_the_vault_and_refuses_when_they_run_out() {
    let root = common::temp_dir("vault-id-pool");
    // 255 of the default 256 ids are bound, to values this run will not see.
    let mut table = mask::vault::VaultTable::default();
    for id in 1..mask::replace::DEFAULT_SESSION_CAPACITY {
        table.records.push(VaultRecord {
            token: format!("⟦人名{id}⟧"),
            value: format!("前例{id}"),
            occurrences: 1,
        });
    }

    let mut session = Session::new(dictionary(), false);
    mask::export::bind_against_vault(&mut session, &table).expect("imports 255 bindings");
    let src = write_tree(&root, "raw", "山田太郎\n");
    export_tree(
        &mut session,
        &src,
        &root.join("work"),
        &ExportOptions::default(),
    )
    .expect("exports");
    let masked = std::fs::read_to_string(root.join("work/notes.txt")).unwrap();
    let expected = format!("⟦人名{}⟧", mask::replace::DEFAULT_SESSION_CAPACITY);
    assert!(
        masked.contains(&expected),
        "the only free id must be the one handed out: {masked}"
    );
    for record in &table.records {
        assert!(
            !masked.contains(&record.token),
            "a bound id was handed to a different value: {} in {masked}",
            record.token
        );
    }

    // One more entity, no id left: the export fails closed, it does not reuse.
    let full_src = write_tree(&root, "raw-more", "佐藤次郎\n");
    let error = export_tree(
        &mut session,
        &full_src,
        &root.join("work-full"),
        &ExportOptions::default(),
    )
    .expect_err("the id space is exhausted");
    assert!(format!("{error:#}").contains("full"), "{error:#}");
}

/// A token clash is fatal for the export, never "keep the older value": the
/// working copy was already written with the new meaning, so keeping the old
/// value is exactly what would make a restore emit the wrong person.
#[test]
fn a_token_clash_fails_the_export_instead_of_keeping_the_old_value() {
    let root = common::temp_dir("vault-clash");
    let src = write_tree(&root, "raw", "顧客: 山田太郎\n");

    // A session that was *not* seeded from the vault — the pre-fix shape.
    let mut session = Session::new(dictionary(), false);
    export_tree(
        &mut session,
        &src,
        &root.join("work"),
        &ExportOptions::default(),
    )
    .expect("exports");
    let token = session.pseudonyms.tokens().remove(0);

    // The vault already binds that token to somebody else.
    let mut table = mask::vault::VaultTable {
        records: vec![VaultRecord {
            token: token.clone(),
            value: "別人".to_string(),
            occurrences: 1,
        }],
    };
    let clash =
        mask::export::merge_into_vault(&mut table, &session).expect_err("a clash must be fatal");
    assert_eq!(clash.token, token);
    // Fatal means the table is untouched: nothing was overwritten, nothing was
    // added, and the token still restores to the value the vault recorded.
    assert_eq!(table.records.len(), 1);
    assert_eq!(table.records[0].value, "別人");
}

/// A table that binds one token to two values cannot be restored correctly by
/// any merge rule, so the export refuses before masking anything.
#[test]
fn a_vault_that_binds_one_token_to_two_values_is_refused() {
    let mut session = Session::new(UserDictionary::new(), false);
    let table = mask::vault::VaultTable {
        records: vec![
            VaultRecord {
                token: "⟦人名7⟧".to_string(),
                value: "山田太郎".to_string(),
                occurrences: 1,
            },
            VaultRecord {
                token: "⟦人名7⟧".to_string(),
                value: "鈴木一郎".to_string(),
                occurrences: 1,
            },
        ],
    };
    let clash = mask::export::bind_against_vault(&mut session, &table)
        .expect_err("an inconsistent vault is refused");
    assert_eq!(clash.token, "⟦人名7⟧");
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
