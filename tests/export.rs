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

/// Regression: the destination was validated on a lexically normalized
/// spelling but created and written through the kernel's resolution, which
/// expands a symlinked component *before* applying `..` — the opposite order.
/// `link/../out` (with `link` -> `src/sub`) was validated as `<root>/out` but
/// written as `<src>/out`, silently replacing source files with no `--force`
/// while the report claimed the source was untouched. A `..` in the
/// destination spelling is now refused outright, and the destination controls
/// are re-run against the kernel-resolved root.
#[cfg(unix)]
#[test]
fn refuses_a_destination_spelled_through_a_symlinked_component_and_parent_dir() {
    let root = tree("export-dst-parent-dir");
    let src = root.join("raw");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::create_dir_all(src.join("out")).unwrap();
    std::fs::write(src.join("note.txt"), "hello world\n").unwrap();
    std::fs::write(src.join("out/note.txt"), "ORIGINAL\n").unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(src.join("sub"), &link).unwrap();

    let mut session = session();
    let error = export_tree(
        &mut session,
        &src,
        &root.join("link/../out"),
        &ExportOptions::default(),
    )
    .expect_err("a '..' after a symlinked component is refused");
    let message = format!("{error:#}");
    assert!(message.contains(".."), "{message}");

    // The source tree is untouched and nothing was created anywhere: not at
    // the kernel-resolved target inside the source, not at the lexical one.
    assert_eq!(
        std::fs::read_to_string(src.join("out/note.txt")).unwrap(),
        "ORIGINAL\n"
    );
    assert_eq!(std::fs::read_dir(src.join("out")).unwrap().count(), 1);
    assert!(
        !root.join("out").exists(),
        "the lexical target was never created"
    );
}

/// A `..` in the destination spelling is refused even when nothing symlinked
/// is involved: the kernel and the lexical normalizer apply it in different
/// orders whenever any component on the way is a symlink, and the export
/// cannot tell which world it is in from the spelling alone.
#[test]
fn refuses_a_destination_spelling_that_contains_a_parent_dir_component() {
    let root = tree("export-dst-dotdot");
    let src = root.join("raw");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("a.txt"), "hello\n").unwrap();

    let mut session = session();
    let error = export_tree(
        &mut session,
        &src,
        &root.join("work/../work2"),
        &ExportOptions::default(),
    )
    .expect_err("a '..' component is refused");
    assert!(format!("{error:#}").contains(".."), "{error:#}");
    assert!(!root.join("work").exists());
    assert!(!root.join("work2").exists());
}

/// The working copy's stated contract is owner-only: mode-600 files, and
/// directories this run creates at mode 0700 — from the moment of creation,
/// not as a chmod after the bytes are on disk.
#[cfg(unix)]
#[test]
fn created_files_and_directories_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let root = tree("export-modes");
    let src = root.join("raw");
    let dst = root.join("work");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("note.txt"), "山田太郎\n").unwrap();
    std::fs::write(src.join("sub/list.txt"), "hello\n").unwrap();

    let mut session = session();
    export_tree(&mut session, &src, &dst, &ExportOptions::default()).expect("exports");

    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dst.join("note.txt")), 0o600, "files are owner-only");
    assert_eq!(mode(&dst.join("sub/list.txt")), 0o600);
    assert_eq!(
        mode(&dst),
        0o700,
        "a destination this run creates is mode 0700"
    );
    assert_eq!(
        mode(&dst.join("sub")) & 0o077,
        0,
        "a created subdirectory owes nothing to group/other"
    );
}

/// Regression: the temp file used to be created at the umask mode and chmodded
/// 600 only after write+fsync, leaving the payload group/other readable for
/// the whole window. A watcher stats every temp file mid-write; not one
/// sample may carry a group/other bit.
#[cfg(unix)]
#[test]
fn temp_files_are_never_group_or_other_readable_mid_write() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let root = tree("export-temp-mode");
    let src = root.join("raw");
    let dst = root.join("work");
    std::fs::create_dir_all(&src).unwrap();
    // Many files, so many temp files, each alive for its own write+fsync: the
    // window is wide enough for a polling watcher to observe it.
    for index in 0..64 {
        std::fs::write(
            src.join(format!("blob{index:02}.bin")),
            vec![0xFFu8; 1024 * 1024],
        )
        .unwrap();
    }

    let observing = Arc::new(AtomicBool::new(true));
    let samples: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let watcher = {
        let observing = Arc::clone(&observing);
        let samples = Arc::clone(&samples);
        let dst = dst.clone();
        std::thread::spawn(move || {
            while observing.load(Ordering::Relaxed) {
                if let Ok(entries) = std::fs::read_dir(&dst) {
                    for entry in entries.flatten() {
                        let name = entry.file_name();
                        let name = name.to_string_lossy();
                        if name.starts_with('.') && name.ends_with(".masktmp") {
                            if let Ok(meta) = entry.metadata() {
                                samples
                                    .lock()
                                    .unwrap()
                                    .push(meta.permissions().mode() & 0o777);
                            }
                        }
                    }
                }
            }
        })
    };

    let mut session = Session::new(UserDictionary::new(), false);
    let options = ExportOptions {
        copy_unknown: true,
        ..ExportOptions::default()
    };
    let report = export_tree(&mut session, &src, &dst, &options).expect("exports");
    observing.store(false, Ordering::Relaxed);
    watcher.join().unwrap();

    assert_eq!(report.copied_unknown.len(), 64, "{report:?}");
    let samples = samples.lock().unwrap();
    assert!(
        !samples.is_empty(),
        "the watcher never observed a temp file mid-write"
    );
    for mode in samples.iter() {
        assert_eq!(
            mode & 0o077,
            0,
            "a temp file was group/other readable mid-write (mode {mode:o})"
        );
    }
}

/// Regression: the name gate ran per file against the bindings current at
/// that moment, so a value first detected in a later-processed file survived
/// in an earlier file's delivered name, with a clean report. Byte-sorted
/// order puts an ASCII-led name before the file whose content first binds the
/// value; the gate now re-runs over every written name against the session's
/// final bindings before the report goes out.
#[test]
fn refuses_a_name_that_only_a_later_processed_file_binds() {
    let root = tree("export-name-gate-delivery");
    let src = root.join("raw");
    let dst = root.join("work");
    std::fs::create_dir_all(&src).unwrap();
    // 'A' (0x41) sorts before 'b' (0x62): this file is processed while nothing
    // has bound 山田太郎 yet, so its per-file name check sees an empty table.
    std::fs::write(src.join("A-山田太郎.txt"), "hello world\n").unwrap();
    // The honorific layer binds 山田太郎 here, for the first time in the run.
    std::fs::write(src.join("b.txt"), "山田太郎さんに連絡する\n").unwrap();

    let mut session = Session::new(UserDictionary::new(), false);
    let error = export_tree(&mut session, &src, &dst, &ExportOptions::default())
        .expect_err("the delivery-time name gate refuses the export");
    let text = format!("{error:#}");
    assert!(text.contains("output gate"), "{text}");
    assert!(text.contains("file name this export wrote"), "{text}");
    assert!(
        !text.contains("山田太郎"),
        "the report must not carry the value: {text}"
    );
    // The value really was bound — by the later file's content.
    assert!(
        session
            .pseudonyms
            .raw_values()
            .iter()
            .any(|value| value == "山田太郎"),
        "the session should have bound the value from b.txt"
    );
}
