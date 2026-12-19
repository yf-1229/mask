//! CLI-level vault tests driven through a pseudo-terminal.
//!
//! The passphrase is read from `/dev/tty` only — no flag, environment
//! variable or file form — so no test can drive `mask export` / `mask
//! restore` through the real binary without a terminal, and every existing
//! vault test stops at the library. That left the CLI wiring of the vault
//! advisory lock (and the restore terminal escaping) verified by source
//! review only. This file gives the binary its own pty — `openpty` plus
//! `setsid`/`TIOCSCTTY` in `pre_exec`, the same dependency-free extern
//! pattern `src/vault.rs` uses for `flock` — so the command under test gets
//! a controlling terminal that is never the operator's real one.
//!
//! Linux only: the `TIOCSCTTY` constant and libutil's `openpty` are used
//! directly. Everything runs against synthetic vaults in temporary
//! directories, and `--allow-agent-host` is the documented test override
//! (the runtime gate would otherwise refuse the test harness's own
//! ancestry), exactly as `tests/export.rs` already does.

#![cfg(target_os = "linux")]

mod common;

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::io::FromRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use mask::vault::{Vault, VaultRecord};

const PASSPHRASE: &str = "correct horse battery staple";
/// Linux `TIOCSCTTY`: make the terminal on fd 0 the controlling terminal.
const TIOCSCTTY: u64 = 0x540E;
const F_SETFD: i32 = 2;
const FD_CLOEXEC: i32 = 1;

extern "C" {
    fn setsid() -> i32;
    /// Fixed-argument declaration of C's variadic `ioctl`: every call here
    /// passes exactly one argument, which sits in a register on the targets
    /// this test compiles for.
    fn ioctl(fd: i32, request: u64, arg: u64) -> i32;
    fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
}

#[link(name = "util")]
extern "C" {
    fn openpty(
        amaster: *mut i32,
        aslave: *mut i32,
        name: *mut std::ffi::c_char,
        termp: *const std::ffi::c_void,
        winp: *const std::ffi::c_void,
    ) -> i32;
}

/// The outcome of one pty run: the exit code (`None` when the watchdog had
/// to kill the child) and every byte the pty carried, in order.
struct PtyRun {
    code: Option<i32>,
    output: Vec<u8>,
}

impl PtyRun {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.output).into_owned()
    }
}

/// Remove every `MASK_*` variable so the child cannot pick up the ambient
/// session's configuration overrides.
fn scrub_mask_env(command: &mut Command) -> &mut Command {
    let keys: Vec<String> = std::env::vars()
        .map(|(key, _)| key)
        .filter(|key| key.starts_with("MASK_"))
        .collect();
    for key in keys {
        command.env_remove(&key);
    }
    command
}

/// Run `command` with a pty slave as stdin/stdout/stderr and as the
/// controlling terminal. Each time `prompt` newly appears in the output,
/// `input` is written to the master (so a re-prompt gets a fresh answer).
/// The watchdog kills the child after `timeout`; the returned output is
/// everything the pty carried, prompt echo included.
///
/// The command is taken by value and dropped right after the spawn: a
/// `Command` keeps its stdio handles alive, and a slave fd held open by the
/// parent would keep the master's read from ever seeing EOF.
fn run_under_pty(mut command: Command, prompt: &str, input: &str, timeout: Duration) -> PtyRun {
    let mut master: i32 = -1;
    let mut slave: i32 = -1;
    // SAFETY: `openpty` writes two valid, owned fds on success; the name,
    // termios and winsize pointers are null, which the C API accepts.
    let rc = unsafe {
        openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0, "openpty failed: {}", std::io::Error::last_os_error());
    // SAFETY: `master` is a valid fd; setting CLOEXEC keeps it out of the
    // child, or the parent's read would never see EOF when the child exits.
    unsafe {
        fcntl(master, F_SETFD, FD_CLOEXEC);
    }
    // SAFETY: `slave` is a valid, owned fd from `openpty`; the File takes
    // ownership exactly once.
    let slave_file = unsafe { File::from_raw_fd(slave) };

    command
        .stdin(slave_file.try_clone().expect("clone the slave"))
        .stdout(slave_file.try_clone().expect("clone the slave"))
        .stderr(slave_file.try_clone().expect("clone the slave"));
    // SAFETY: `pre_exec` runs in the child after the stdio fds are
    // duplicated and before exec. `setsid` detaches the child from the
    // parent's session and `TIOCSCTTY` on fd 0 (the slave, already dup2'd to
    // stdin) makes the pty its controlling terminal, so the child's
    // `/dev/tty` resolves to this pty — never to the operator's real
    // terminal. Both calls are async-signal-safe and allocate nothing.
    unsafe {
        command.pre_exec(|| {
            if setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if ioctl(0, TIOCSCTTY, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = command.spawn().expect("cannot spawn under the pty");
    // Dropping the command drops the parent's copies of the slave fds; with
    // `slave_file` gone too, only the child holds the slave open.
    drop(command);
    drop(slave_file);

    // SAFETY: `master` is a valid, owned fd from `openpty`; the File takes
    // ownership exactly once. The clone gives the reader thread's writer its
    // own handle to the same full-duplex pty.
    let master_file = unsafe { File::from_raw_fd(master) };
    let mut writer = master_file.try_clone().expect("clone the master");

    let prompt = prompt.as_bytes().to_vec();
    let input = input.as_bytes().to_vec();
    let reader = std::thread::spawn(move || {
        let mut stream = master_file;
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        let mut answered = 0usize;
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    // Answer every new appearance of the prompt (a re-prompt
                    // gets a fresh answer), never the same one twice.
                    let appearances = buf
                        .windows(prompt.len())
                        .filter(|window| *window == prompt.as_slice())
                        .count();
                    while answered < appearances {
                        let _ = writer.write_all(&input);
                        let _ = writer.flush();
                        answered += 1;
                    }
                }
                // EIO: the last slave fd closed and the child is gone.
                Err(_) => break,
            }
        }
        buf
    });

    let start = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if start.elapsed() < timeout => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let output = reader.join().expect("the reader thread panicked");
    PtyRun { code, output }
}

/// A command for the real binary with the ambient session scrubbed: no
/// `MASK_*` overrides, and HOME/XDG_CONFIG_HOME point at the test's own
/// directory so no operator config can be read.
fn mask_command(root: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mask"));
    command
        .args(args)
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root.join("config"));
    scrub_mask_env(&mut command);
    command
}

/// A vault, a config and a source tree, all synthetic and under `root`.
struct Fixture {
    root: PathBuf,
    config: PathBuf,
    vault_dir: PathBuf,
    src: PathBuf,
}

fn fixture(name: &str, note: &str) -> Fixture {
    let root = common::temp_dir(name);
    let config = common::config_file("pty.toml", &common::dict_file::<&str, &str>(&[]), "");
    let vault_dir = root.join("vault");
    Vault::at(&vault_dir)
        .create(Some(PASSPHRASE))
        .expect("creates the vault");
    let src = root.join("raw");
    std::fs::create_dir_all(&src).expect("mkdir");
    std::fs::write(src.join("notes.txt"), note).expect("write the note");
    Fixture {
        root,
        config,
        vault_dir,
        src,
    }
}

impl Fixture {
    fn export_args(&self) -> Vec<String> {
        vec![
            "--no-color".into(),
            // Non-interactive: ambiguous candidates mask without asking, so
            // the run never stops at the judge's confirmation prompt.
            "--yes".into(),
            "--allow-agent-host".into(),
            "--config".into(),
            self.config.to_string_lossy().into_owned(),
            "--vault-path".into(),
            self.vault_dir.to_string_lossy().into_owned(),
            self.src.to_string_lossy().into_owned(),
            self.root.join("work").to_string_lossy().into_owned(),
        ]
    }

    fn restore_args(&self, file: &Path) -> Vec<String> {
        vec![
            "--no-color".into(),
            "--yes".into(),
            "--config".into(),
            self.config.to_string_lossy().into_owned(),
            "restore".into(),
            file.to_string_lossy().into_owned(),
            "--vault-path".into(),
            self.vault_dir.to_string_lossy().into_owned(),
            // Restore's own flag, not the top-level one: it must follow the
            // subcommand.
            "--allow-agent-host".into(),
        ]
    }

    fn run(&self, args: &[String], timeout: Duration) -> PtyRun {
        let refs: Vec<&str> = args.iter().map(|a| a.as_str()).collect();
        run_under_pty(
            mask_command(&self.root, &refs),
            "vault passphrase",
            &format!("{PASSPHRASE}\n"),
            timeout,
        )
    }
}

#[test]
fn the_harness_gives_the_child_its_own_controlling_terminal() {
    // Probe the harness itself: the child reads a line from /dev/tty and
    // echoes it back. If the pty were not the controlling terminal, /dev/tty
    // would not open (or would be the operator's real terminal) and this
    // could not pass.
    let root = common::temp_dir("pty-probe");
    let probe = root.join("probe.sh");
    std::fs::write(
        &probe,
        "#!/bin/sh\necho 'feed:'\nread x < /dev/tty\necho \"got:$x\"\n",
    )
    .expect("write the probe");
    let mut command = Command::new("/bin/sh");
    command.arg(&probe);
    let run = run_under_pty(command, "feed:", "hello-pty\n", Duration::from_secs(20));
    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(run.text().contains("got:hello-pty"), "{}", run.text());
}

#[test]
fn export_and_restore_round_trip_through_the_real_binary() {
    // The normal path through the pty: the export's lock wiring must not
    // break a solo run, and the whole vault workflow works end to end
    // through the binary for the first time in the suite.
    let fixture = fixture("pty-round-trip", "顧客: 山田太郎\n");

    let export = fixture.run(&fixture.export_args(), Duration::from_secs(120));
    assert_eq!(export.code, Some(0), "{}", export.text());
    let masked = std::fs::read_to_string(fixture.root.join("work/notes.txt")).expect("masked file");
    assert!(masked.contains("⟦人名"), "{masked}");
    assert!(!masked.contains("山田太郎"), "{masked}");

    // The vault recorded the binding.
    let vault = Vault::at(&fixture.vault_dir);
    let table = vault.open(Some(PASSPHRASE)).expect("opens the table");
    assert_eq!(table.records.len(), 1, "{table:?}");
    assert_eq!(table.records[0].value, "山田太郎");

    // Restore through the binary resolves the token back to the value.
    let restore = fixture.run(
        &fixture.restore_args(&fixture.root.join("work/notes.txt")),
        Duration::from_secs(120),
    );
    assert_eq!(restore.code, Some(0), "{}", restore.text());
    assert!(
        restore.text().contains("山田太郎"),
        "the restored value never reached the terminal: {}",
        restore.text()
    );
}

#[test]
fn a_concurrent_export_refuses_at_the_cli_with_busy() {
    // The lock wiring at the CLI: with the vault's lock held by another
    // process, the export prompts, then refuses with `Busy` after the
    // bounded wait (DEFAULT_LOCK_WAIT, 10s — this test takes that long) and
    // writes no working copy.
    let fixture = fixture("pty-busy", "顧客: 山田太郎\n");
    let vault = Vault::at(&fixture.vault_dir);
    let _held = vault
        .lock_waiting(Duration::from_secs(30))
        .expect("the test holds the lock");

    let run = fixture.run(&fixture.export_args(), Duration::from_secs(60));
    assert_eq!(run.code, Some(1), "{}", run.text());
    assert!(run.text().contains("busy"), "{}", run.text());
    assert!(
        !fixture.root.join("work").exists(),
        "a refused export writes no working copy"
    );
}

#[test]
fn the_top_level_allow_agent_host_governs_restore_too() {
    // The top-level flag's help says "export/restore", but it used to be
    // silently ignored for restore — only the subcommand's own flag (which
    // must follow `restore`) worked. The flag now propagates, and this test
    // pins it end to end: the flag sits before the subcommand.
    let fixture = fixture("pty-top-level-flag", "顧客: 山田太郎\n");
    let export = fixture.run(&fixture.export_args(), Duration::from_secs(120));
    assert_eq!(export.code, Some(0), "{}", export.text());

    let args = vec![
        "--no-color".to_string(),
        "--yes".to_string(),
        "--allow-agent-host".to_string(),
        "--config".to_string(),
        fixture.config.to_string_lossy().into_owned(),
        "restore".to_string(),
        fixture
            .root
            .join("work/notes.txt")
            .to_string_lossy()
            .into_owned(),
        "--vault-path".to_string(),
        fixture.vault_dir.to_string_lossy().into_owned(),
    ];
    let run = fixture.run(&args, Duration::from_secs(120));
    assert_eq!(run.code, Some(0), "{}", run.text());
    assert!(run.text().contains("山田太郎"), "{}", run.text());
}

#[test]
fn restore_escapes_hostile_fragments_at_the_cli() {
    // The run-4 finding restore-unescaped-fragment-terminal-injection, now
    // driven through the real binary: an unresolved token carrying ESC/BEL
    // must reach the terminal only in escaped form, on both the restored
    // text and the warning that embeds the fragment.
    let fixture = fixture("pty-restore-escape", "顧客: 山田太郎\n");
    let vault = Vault::at(&fixture.vault_dir);
    vault.unlock(PASSPHRASE).expect("unlocks");
    let mut table = vault.open(None).expect("opens the table");
    table.records.push(VaultRecord {
        token: "⟦人名1⟧".to_string(),
        value: "山田太郎".to_string(),
        occurrences: 1,
    });
    vault.save(None, &table).expect("saves the table");

    let mut hostile = String::from("⟦人名1⟧さんと");
    hostile.push('⟦');
    hostile.push('\u{1b}');
    hostile.push_str("]52;c;QVRUQUNLRVI=");
    hostile.push('\u{7}');
    hostile.push('⟧');
    hostile.push_str("です\n");
    let file = fixture.root.join("hostile.md");
    std::fs::write(&file, &hostile).expect("write the hostile file");

    let run = fixture.run(&fixture.restore_args(&file), Duration::from_secs(120));
    assert_eq!(run.code, Some(0), "{}", run.text());
    let text = run.text();
    assert!(text.contains("山田太郎"), "{}", text);
    assert!(
        !run.output.contains(&0x1b),
        "a raw ESC reached the terminal: {:?}",
        run.output
    );
    assert!(
        !run.output.contains(&0x07),
        "a raw BEL reached the terminal: {:?}",
        run.output
    );
    assert!(text.contains("\\e]52;c;QVRUQUNLRVI="), "{}", text);
    assert!(text.contains("\\u{0007}"), "{}", text);
}
