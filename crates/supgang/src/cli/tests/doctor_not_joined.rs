//! `doctor` on a computer that has not joined a hive says so, and still fails
//! on state that is damaged or unsafe.

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::ExitCode};

use serde_json::{Value, json};

type Error = Box<dyn std::error::Error>;

fn doctor(state: &Path, json: bool) -> Result<(ExitCode, String), Error> {
    let state = state.to_str().ok_or("temporary path was not UTF-8")?;
    let mut arguments = vec!["supgang"];
    if json {
        arguments.push("--json");
    }
    arguments.extend(["--state-dir", state, "doctor"]);
    let mut output = Vec::new();
    let mut error = Vec::new();
    let code = crate::cli::run(arguments, &mut output, &mut error);
    Ok((code, String::from_utf8(output)?))
}

fn check<'a>(report: &'a Value, id: &str) -> Option<&'a Value> {
    report
        .get("checks")?
        .as_array()?
        .iter()
        .find(|check| check.get("id") == Some(&json!(id)))
}

/// Asserts a not-joined report in JSON and text, and returns its next step.
fn assert_not_joined(state: &Path) -> Result<String, Error> {
    let (code, output) = doctor(state, true)?;
    assert_eq!(code, ExitCode::SUCCESS, "{output}");
    let report: Value = serde_json::from_str(&output)?;
    assert_eq!(report.get("schema"), Some(&json!("supgang.doctor/v1")));
    assert_eq!(report.get("status"), Some(&json!("not-joined")));
    for id in ["identity", "authoritative-state"] {
        let found = check(&report, id).ok_or("missing check")?;
        assert_eq!(found.get("status"), Some(&json!("not-joined")), "{id}");
    }
    assert!(!output.contains("failed validation"), "{output}");
    let (code, text) = doctor(state, false)?;
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(text.starts_with("Supgang doctor: not-joined\n"), "{text}");
    Ok(check(&report, "authoritative-state")
        .and_then(|found| found.get("detail"))
        .and_then(Value::as_str)
        .ok_or("missing detail")?
        .to_owned())
}

fn private_directory(path: &Path) -> Result<(), Error> {
    fs::create_dir(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[test]
fn a_fresh_state_directory_is_reported_as_not_joined_with_the_next_step() -> Result<(), Error> {
    let directory = crate::storage::test_tempdir()?;
    let state = directory.path().join("state");
    // Missing, then empty: nothing is created by asking.
    let missing = assert_not_joined(&state)?;
    assert!(missing.contains("supgang join-request"), "{missing}");
    assert!(missing.contains("supgang init"), "{missing}");
    assert!(fs::symlink_metadata(&state).is_err());
    private_directory(&state)?;
    assert_eq!(assert_not_joined(&state)?, missing);
    Ok(())
}

#[test]
fn a_join_request_without_a_join_is_reported_as_requested() -> Result<(), Error> {
    let directory = crate::storage::test_tempdir()?;
    let state = directory.path().join("state");
    drop(crate::storage::create_pending_identity(&state)?);
    let next = assert_not_joined(&state)?;
    assert!(next.starts_with("join requested, not joined yet"), "{next}");
    assert!(next.contains("supgang join"), "{next}");
    Ok(())
}

/// Asserts that doctor fails on the state, as it did before this change.
fn assert_fails(state: &Path) -> Result<(), Error> {
    let (code, output) = doctor(state, true)?;
    assert_ne!(code, ExitCode::SUCCESS, "{output}");
    let report: Value = serde_json::from_str(&output)?;
    assert_eq!(report.get("status"), Some(&json!("error")), "{output}");
    Ok(())
}

#[test]
fn damaged_or_unsafe_state_still_fails() -> Result<(), Error> {
    let directory = crate::storage::test_tempdir()?;
    // A damaged pending key.
    let damaged = directory.path().join("damaged");
    drop(crate::storage::create_pending_identity(&damaged)?);
    let pending = damaged.join(crate::storage::PENDING_FILE_NAME);
    let mut bytes = fs::read(&pending)?;
    if let Some(byte) = bytes.last_mut() {
        *byte ^= 1;
    }
    fs::write(&pending, bytes)?;
    assert_fails(&damaged)?;
    // An empty directory that others may read.
    let open = directory.path().join("open");
    private_directory(&open)?;
    fs::set_permissions(&open, fs::Permissions::from_mode(0o755))?;
    assert_fails(&open)?;
    // Some other file beside a valid pending key, or alone.
    let other = directory.path().join("other");
    drop(crate::storage::create_pending_identity(&other)?);
    fs::write(other.join(crate::storage::JOURNAL_FILE_NAME), b"")?;
    assert_fails(&other)?;
    fs::remove_file(other.join(crate::storage::PENDING_FILE_NAME))?;
    assert_fails(&other)?;
    // A symlink in place of the directory.
    let link = directory.path().join("link");
    std::os::unix::fs::symlink(directory.path().join("missing"), &link)?;
    assert_fails(&link)?;
    Ok(())
}
