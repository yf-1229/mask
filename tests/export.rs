//! `mask <src> <dst>`: the masked working copy, and the fail-closed rules
//! around it.
//!
//! These drive the library directly: the CLI path prompts for a vault
//! passphrase on a terminal, which a test process does not own by design (the
//! passphrase has no flag, environment or file form). What a test *can* prove
//! without a terminal is the tree handling, the report, and the refusals —
//! plus the binary's error paths.

mod common;

use std::path::Path;

use mask::detect::dictionary::UserDictionary;
use mask::export::{export_tree, ExportOptions};
use mask::session::Session;
use mask::types::EntityType;

fn session() -> Session {
    Session::new(
        UserDictionary::from_terms(vec![("山田太郎".to_string(), EntityType::Person)]),
        true,
    )
}

fn tree(name: &str) -> std::path::PathBuf {
    common::temp_dir(name)
}

#[test]
fn masks_text_and_never_touches_the_source() {
    let root = tree("export-text");
    let src = root.join("raw");
    let dst = root.join("work");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("notes.md"), "# 山田太郎\ncall 090-1234-5678\n").unwrap();
    std::fs::write(src.join("sub/list.txt"), "山田太郎 様\n").unwrap();
    let before = std::fs::read_to_string(src.join("notes.md")).unwrap();

    let mut session = session();
    let report = export_tree(&mut session, &src, &dst, &ExportOptions::default()).expect("exports");

    assert_eq!(report.masked.len(), 2, "{report:?}");
    assert!(report.excluded.is_empty(), "{report:?}");
    let masked = std::fs::read_to_string(dst.join("notes.md")).unwrap();
    assert!(!masked.contains("山田太郎"), "{masked}");
    assert!(!masked.contains("090-1234-5678"), "{masked}");
    assert!(masked.contains("⟦人名"), "{masked}");
    assert!(dst.join("sub/list.txt").is_file());
    // The source is a copy source only.
    assert_eq!(
        std::fs::read_to_string(src.join("notes.md")).unwrap(),
        before
    );
}

#[test]
fn excludes_binaries_symlinks_and_images_by_default() {
    let root = tree("export-exclude");
    let src = root.join("raw");
    let dst = root.join("work");
    let outside = root.join("outside.txt");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(&outside, "山田太郎\n").unwrap();
    std::fs::write(src.join("blob.bin"), [0u8, 159, 146, 150]).unwrap();
    std::fs::write(src.join("photo.png"), [0x89, b'P', b'N', b'G']).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, src.join("link.txt")).unwrap();

    let mut session = session();
    let report = export_tree(&mut session, &src, &dst, &ExportOptions::default()).expect("exports");

    assert!(report.masked.is_empty(), "{report:?}");
    assert!(!dst.join("blob.bin").exists());
    assert!(!dst.join("photo.png").exists());
    #[cfg(unix)]
    {
        assert!(!dst.join("link.txt").exists());
        assert!(
            report
                .excluded
                .iter()
                .any(|excluded| excluded.path == "link.txt" && excluded.reason.contains("symlink")),
            "{report:?}"
        );
    }
    assert!(
        report
            .excluded
            .iter()
            .any(|excluded| excluded.path == "blob.bin"),
        "{report:?}"
    );
    assert!(
        report
            .excluded
            .iter()
            .any(|excluded| excluded.path == "photo.png" && excluded.reason.contains("pixels")),
        "{report:?}"
    );
}

#[test]
fn copy_unknown_is_the_recorded_override() {
    let root = tree("export-copy-unknown");
    let src = root.join("raw");
    let dst = root.join("work");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("blob.bin"), [0u8, 159, 146, 150]).unwrap();

    let mut session = session();
    let options = ExportOptions {
        copy_unknown: true,
        ..ExportOptions::default()
    };
    let report = export_tree(&mut session, &src, &dst, &options).expect("exports");

    assert_eq!(report.copied_unknown, vec!["blob.bin".to_string()]);
    assert_eq!(
        std::fs::read(dst.join("blob.bin")).unwrap(),
        vec![0u8, 159, 146, 150]
    );
}

#[test]
fn refuses_to_merge_into_a_non_empty_destination() {
    let root = tree("export-nonempty");
    let src = root.join("raw");
    let dst = root.join("work");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(src.join("a.txt"), "hello\n").unwrap();
    std::fs::write(dst.join("stale.txt"), "old\n").unwrap();

    let mut session = session();
    let error = export_tree(&mut session, &src, &dst, &ExportOptions::default())
        .expect_err("refuses a non-empty destination");
    assert!(format!("{error:#}").contains("not empty"), "{error:#}");

    let options = ExportOptions {
        force: true,
        ..ExportOptions::default()
    };
    export_tree(&mut session, &src, &dst, &options).expect("--force writes into it");
    assert!(dst.join("a.txt").is_file());
}

#[test]
fn refuses_a_destination_inside_the_source() {
    let root = tree("export-inside");
    let src = root.join("raw");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("a.txt"), "hello\n").unwrap();

    let mut session = session();
    let error = export_tree(
        &mut session,
        &src,
        &src.join("work"),
        &ExportOptions::default(),
    )
    .expect_err("destination inside the source");
    assert!(
        format!("{error:#}").contains("inside the source"),
        "{error:#}"
    );
}

/// The same refusal has to survive a destination spelled differently from the
/// canonical source: `export_tree` canonicalizes the source (resolving symlinks,
/// and on Windows adding a `\\?\` prefix), so the destination is resolved the
/// same way before the two are compared.
#[cfg(unix)]
#[test]
fn refuses_a_destination_inside_the_source_spelled_through_a_symlink() {
    let root = tree("export-inside-symlink");
    let real = root.join("real");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("a.txt"), "hello\n").unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let mut session = session();
    let error = export_tree(
        &mut session,
        &link,
        &link.join("work"),
        &ExportOptions::default(),
    )
    .expect_err("destination inside the source");
    assert!(
        format!("{error:#}").contains("inside the source"),
        "{error:#}"
    );
    assert!(!real.join("work").exists(), "nothing was written");
}

/// `--force` authorises a merge into a non-empty destination and nothing more.
/// A symlinked subdirectory inside that destination must fail the export closed:
/// writing through it would create files outside the tree the operator named,
/// which `--force` never authorised. (Commit 9cc1434 resolved the destination
/// root; this is the rest of the path.)
#[cfg(unix)]
#[test]
fn refuses_a_symlinked_subdirectory_inside_the_destination() {
    let root = tree("export-dst-symlink-dir");
    let src = root.join("raw");
    let dst = root.join("work");
    let outside = root.join("outside");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("sub/list.txt"), "山田太郎\n").unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, dst.join("sub")).unwrap();

    let mut session = session();
    let options = ExportOptions {
        force: true,
        ..ExportOptions::default()
    };
    let error = export_tree(&mut session, &src, &dst, &options)
        .expect_err("a symlinked subdirectory is refused");
    let message = format!("{error:#}");
    assert!(message.contains("symlink"), "{message}");
    assert!(
        !outside.join("list.txt").exists(),
        "nothing may be written through the link: {:?}",
        std::fs::read_dir(&outside).map(|entries| entries.count())
    );
}

/// The same rule for the file's own name: a symlink planted where the masked
/// file would go is refused, not followed and not replaced.
#[cfg(unix)]
#[test]
fn refuses_a_symlink_at_the_output_name() {
    let root = tree("export-dst-symlink-file");
    let src = root.join("raw");
    let dst = root.join("work");
    let victim = root.join("victim.txt");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("a.txt"), "山田太郎\n").unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(&victim, "untouched\n").unwrap();
    std::os::unix::fs::symlink(&victim, dst.join("a.txt")).unwrap();

    let mut session = session();
    let options = ExportOptions {
        force: true,
        ..ExportOptions::default()
    };
    let error = export_tree(&mut session, &src, &dst, &options).expect_err("refused");
    assert!(format!("{error:#}").contains("symlink"), "{error:#}");
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched\n");
}

#[test]
fn refuses_a_source_file_name_that_carries_a_detected_value() {
    // The gate read only the masked *text*, while the writer took the source
    // name verbatim: the working copy's file name was the one artefact that
    // still held a real value.
    let root = tree("export-name-gate");
    let src = root.join("raw");
    let dst = root.join("work");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("sub/山田太郎.md"), "山田太郎 様\n").unwrap();

    let mut session = session();
    let error = export_tree(&mut session, &src, &dst, &ExportOptions::default())
        .expect_err("refused by the name gate");
    let text = format!("{error:#}");
    assert!(text.contains("output gate"), "{text}");
    assert!(text.contains("file name"), "{text}");
    // Nothing was written, and the report line never repeats the value.
    assert!(!dst.join("sub/山田太郎.md").exists());
    assert!(
        !text.contains("山田太郎"),
        "the report must not carry the value: {text}"
    );
}

#[test]
fn reports_a_likely_miss_by_line_without_naming_the_value() {
    let root = tree("export-suspicion");
    let src = root.join("raw");
    let dst = root.join("work");
    std::fs::create_dir_all(&src).unwrap();
    // 鈴木一郎 is in neither the dictionary nor this session's NER: the
    // honorific hint should fire, and the report must carry the line number
    // only.
    std::fs::write(src.join("letter.txt"), "件名\n鈴木一郎様\n本文\n").unwrap();

    let mut session = Session::new(
        UserDictionary::from_terms(vec![("山田太郎".to_string(), EntityType::Person)]),
        false,
    );
    let report = export_tree(&mut session, &src, &dst, &ExportOptions::default()).expect("exports");

    assert!(!report.is_clean(), "{report:?}");
    assert_eq!(report.suspicions[0].path, "letter.txt");
    assert_eq!(report.suspicions[0].line, 2);
    let rendered = format!("{report:?}");
    assert!(!rendered.contains("鈴木一郎"), "{rendered}");
}

fn binary() -> std::process::Command {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_mask"));
    // An empty config: the machine's own file is never what a test reads.
    let config = common::temp_file("export-isolated.toml", "");
    command.env("MASK_CONFIG", config);
    command
}

#[test]
fn the_cli_names_the_missing_destination_for_a_directory() {
    let root = tree("export-cli-hint");
    let src = root.join("raw");
    std::fs::create_dir_all(&src).unwrap();
    let output = binary()
        .current_dir(&root)
        .arg(&src)
        .output()
        .expect("runs");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("name the destination"), "{stderr}");
}

#[test]
fn the_cli_refuses_export_without_a_vault() {
    let root = tree("export-cli-novault");
    let src = root.join("raw");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("a.txt"), "hello\n").unwrap();
    let vault = root.join("vault");
    let output = binary()
        .current_dir(&root)
        .env("HOME", &root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .args([
            "setup",
            "--vault",
            "--vault-path",
            vault.to_str().unwrap(),
            "--check",
        ])
        .output()
        .expect("runs");
    // `--check` conflicts with `--vault`: the pair is refused, not guessed at.
    assert!(!output.status.success());

    // The agent guard would fire first under a test harness; the documented
    // override keeps this test on the vault check it is about.
    let output = binary()
        .current_dir(&root)
        .env("HOME", &root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .args([
            "--allow-agent-host",
            src.to_str().unwrap(),
            root.join("work").to_str().unwrap(),
        ])
        .output()
        .expect("runs");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no vault"), "{stderr}");
    assert!(!Path::new(&root.join("work")).exists());
}

#[test]
fn restore_and_export_refuse_an_agents_shell() {
    let root = tree("export-cli-agent");
    let output = binary()
        .current_dir(&root)
        .env("HOME", &root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("VIBE_SESSION", "1")
        .args(["restore", "notes.md"])
        .output()
        .expect("runs");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("AI agent") || stderr.contains("agent"),
        "{stderr}"
    );
}
