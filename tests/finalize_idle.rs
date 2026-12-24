//! `ember-agent finalize-idle`: hands never-ended (watched) sessions to ember-persistent.

use std::process::Command;

const EV: &str = r#"{"event_id":"e1","session_id":"a","timestamp_ms":1746086402000,"parent_event_id":null,"trust_zone":"user_input","content_hash":"x","kind":"user_prompt","body":{"text":"hello"}}"#;

fn run(dir: &std::path::Path, idle: &str) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ember-agent"))
        .args(["finalize-idle", "--idle-secs", idle, "--data-dir"])
        .arg(dir)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn finalizes_quiet_sessions_once_and_skips_recent_ones() {
    let dir = std::env::temp_dir().join(format!("ember-fin-idle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sessions")).unwrap();
    std::fs::write(dir.join("sessions/a.jsonl"), format!("{EV}\n")).unwrap();

    let (ok, out) = run(&dir, "100000"); // not idle long enough
    assert!(ok && out.contains("0 finalized"), "{out}");
    assert!(!dir.join("sessions/a.summary.json").exists());

    let (ok, out) = run(&dir, "0");
    assert!(ok && out.contains("1 finalized"), "{out}");
    assert!(dir.join("sessions/a.summary.json").exists());

    let (ok, out) = run(&dir, "0"); // summary now newer than the log
    assert!(ok && out.contains("0 finalized"), "{out}");
}

#[test]
fn unreadable_session_fails_loud() {
    let dir = std::env::temp_dir().join(format!("ember-fin-bad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sessions")).unwrap();
    std::fs::write(dir.join("sessions/bad.jsonl"), "not json\n").unwrap();
    let (ok, out) = run(&dir, "0");
    assert!(!ok, "malformed log must make the command fail: {out}");
}

fn run_err(dir: &std::path::Path) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ember-agent"))
        .args(["finalize-idle", "--idle-secs", "0", "--data-dir"])
        .arg(dir)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn fresh(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("ember-fin-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sessions")).unwrap();
    dir
}

/// What a machine crash leaves (#87): the lost record reads as zero bytes in front of the next one.
#[test]
fn a_crash_gap_is_recorded_once_and_the_session_is_finalized() {
    let dir = fresh("gap");
    let zeros = "\0".repeat(2935);
    std::fs::write(
        dir.join("sessions/a.jsonl"),
        format!("{EV}\n{zeros}{EV}\n{EV}\n"),
    )
    .unwrap();

    let (ok, out, err) = run_err(&dir);
    assert!(!ok, "the run that first sees a gap must be noticed: {out}");
    assert!(
        out.contains("1 finalized, 0 failed, 1 new journal gaps"),
        "{out}"
    );
    assert!(
        err.contains("journal gap: 2935 zero bytes at line 1"),
        "{err}"
    );
    assert!(dir.join("sessions/a.summary.json").exists());
    let log = std::fs::read_to_string(dir.join("findings/__integrity__.jsonl")).unwrap();
    assert_eq!(log.lines().count(), 1, "{log}");
    assert!(
        log.contains("journal_gap") && log.contains("2935 zero bytes at line 1"),
        "{log}"
    );

    // the session writes again and goes quiet again: same gap, already on record
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join("sessions/a.jsonl"))
        .unwrap();
    std::io::Write::write_all(&mut f, format!("{EV}\n").as_bytes()).unwrap();
    drop(f);
    let (ok, out, _) = run_err(&dir);
    assert!(
        ok && out.contains("1 finalized, 0 failed, 0 new journal gaps"),
        "{out}"
    );
    let log = std::fs::read_to_string(dir.join("findings/__integrity__.jsonl")).unwrap();
    assert_eq!(log.lines().count(), 1, "{log}");
}

#[test]
fn a_line_of_zero_bytes_only_is_a_gap_too() {
    let dir = fresh("gap-only");
    std::fs::write(
        dir.join("sessions/a.jsonl"),
        format!("{EV}\n\0\0\0\0\n{EV}\n"),
    )
    .unwrap();
    let (ok, out, _) = run_err(&dir);
    assert!(
        !ok && out.contains("1 finalized, 0 failed, 1 new journal gaps"),
        "{out}"
    );
}

#[test]
fn nothing_else_is_forgiven() {
    for (name, body) in [
        ("zero-inside", format!("{}\0{}\n", &EV[..20], &EV[20..])),
        ("zero-after", format!("{EV}\0\0\n")),
        ("zeros-then-junk", "\0\0\0not json\n".to_string()),
        ("cut", format!("{}\n", &EV[..40])),
    ] {
        let dir = fresh(name);
        std::fs::write(dir.join("sessions/a.jsonl"), body).unwrap();
        let (ok, out, _) = run_err(&dir);
        assert!(
            !ok && out.contains("0 finalized, 1 failed"),
            "{name}: {out}"
        );
        assert!(!dir.join("sessions/a.summary.json").exists(), "{name}");
    }
}

#[test]
fn a_gap_that_cannot_be_recorded_is_a_failure() {
    let dir = fresh("gap-norecord");
    std::fs::write(dir.join("sessions/a.jsonl"), format!("\0\0{EV}\n")).unwrap();
    // a directory where the findings log must be
    std::fs::create_dir_all(dir.join("findings/__integrity__.jsonl")).unwrap();
    let (ok, out, err) = run_err(&dir);
    assert!(!ok && out.contains("0 finalized, 1 failed"), "{out}");
    assert!(err.contains("journal gap not recorded"), "{err}");
    // no summary, so the next run meets the gap again, and again fails
    assert!(!dir.join("sessions/a.summary.json").exists());
    let (ok, out, _) = run_err(&dir);
    assert!(!ok && out.contains("0 finalized, 1 failed"), "{out}");
    // once the log can be written, the gap is recorded
    std::fs::remove_dir(dir.join("findings/__integrity__.jsonl")).unwrap();
    let (ok, out, _) = run_err(&dir);
    assert!(
        !ok && out.contains("1 finalized, 0 failed, 1 new journal gaps"),
        "{out}"
    );
    let (ok, _, _) = run_err(&dir);
    assert!(ok);
}

#[test]
fn finalize_session_records_the_gap_too() {
    let dir = fresh("gap-one");
    std::fs::write(dir.join("sessions/a.jsonl"), format!("\0\0{EV}\n")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ember-agent"))
        .args(["finalize-session", "a", "--data-dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = std::fs::read_to_string(dir.join("findings/__integrity__.jsonl")).unwrap();
    assert!(
        log.contains("journal_gap") && log.lines().count() == 1,
        "{log}"
    );
}

/// `a.b.jsonl` must not be finalized from `a_b.jsonl` (the id is sanitised when the log is opened).
#[test]
fn a_log_name_the_monitor_does_not_write_is_not_finalized() {
    let dir = fresh("name");
    std::fs::write(dir.join("sessions/a_b.jsonl"), format!("{EV}\n")).unwrap();
    std::fs::write(dir.join("sessions/a.b.jsonl"), format!("\0\0{EV}\n")).unwrap();
    let (ok, out, err) = run_err(&dir);
    assert!(
        !ok && out.contains("1 finalized, 1 failed, 0 new journal gaps"),
        "{out}"
    );
    assert!(err.contains("a.b: not a session log name"), "{err}");
    assert!(!dir.join("findings/__integrity__.jsonl").exists());
    // the other session's summary now exists and is fresh: still refused, on every run
    let (ok, out, _) = run_err(&dir);
    assert!(!ok && out.contains("0 finalized, 1 failed"), "{out}");
    // and when nothing is quiet yet
    let (ok, out) = run(&dir, "100000");
    assert!(!ok && out.contains("0 finalized, 1 failed"), "{out}");
}

#[cfg(unix)]
#[test]
fn a_log_whose_name_is_not_utf8_is_a_failure_not_a_skip() {
    use std::os::unix::ffi::OsStrExt;
    let dir = fresh("name-bytes");
    let name = std::ffi::OsStr::from_bytes(b"\xff.jsonl");
    if std::fs::write(dir.join("sessions").join(name), format!("{EV}\n")).is_err() {
        // a file system that refuses such a name (macOS APFS) cannot hold the case
        return;
    }
    let (ok, out, _) = run_err(&dir);
    assert!(!ok && out.contains("0 finalized, 1 failed"), "{out}");
}

#[test]
fn a_log_as_new_as_its_summary_is_read_again() {
    let dir = fresh("tick");
    let log = dir.join("sessions/a.jsonl");
    std::fs::write(&log, format!("{EV}\n")).unwrap();
    let (ok, out, _) = run_err(&dir);
    assert!(ok && out.contains("1 finalized"), "{out}");
    // the log changes in the same clock tick as the summary was written
    let t = std::fs::metadata(dir.join("sessions/a.summary.json"))
        .unwrap()
        .modified()
        .unwrap();
    std::fs::write(&log, format!("{EV}\n\0\0{EV}\n")).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&log)
        .unwrap()
        .set_modified(t)
        .unwrap();
    let (ok, out, _) = run_err(&dir);
    assert!(
        !ok && out.contains("1 finalized, 0 failed, 1 new journal gaps"),
        "{out}"
    );
    // the summary written now is newer: it is not read a third time
    let (ok, out, _) = run_err(&dir);
    assert!(ok && out.contains("0 finalized"), "{out}");
}

#[test]
fn finalize_session_refuses_an_id_the_monitor_does_not_write() {
    let dir = fresh("one-name");
    std::fs::write(dir.join("sessions/a_b.jsonl"), format!("\0\0{EV}\n")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ember-agent"))
        .args(["finalize-session", "a.b", "--data-dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!dir.join("sessions/a_b.summary.json").exists());
    assert!(!dir.join("findings/__integrity__.jsonl").exists());
}

#[test]
fn an_empty_session_id_is_refused() {
    let dir = fresh("empty-id");
    std::fs::write(dir.join("sessions/.jsonl"), format!("{EV}\n")).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_ember-agent"))
        .args(["finalize-session", "", "--data-dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let out = Command::new(env!("CARGO_BIN_EXE_ember-agent"))
        .args(["finalize-idle", "--idle-secs", "0", "--data-dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!dir.join("sessions/.summary.json").exists());
}
