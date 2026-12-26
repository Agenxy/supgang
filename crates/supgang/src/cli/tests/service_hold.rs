//! `status` and `doctor` with a local service hold.

use super::{run, run_json};

/// A hold the owner recorded replaces the not-installed note in `status` and
/// `doctor`, and the stop's reason is checked before any manager is asked.
#[test]
fn status_and_doctor_show_a_local_hold_instead_of_a_bare_stop() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let state = temporary.path().join("state");
    let state_text = state.to_str().ok_or("temporary path was not UTF-8")?;
    run_json(&["supgang", "--json", "--state-dir", state_text, "init"])?;

    let status = run_json(&["supgang", "--json", "--state-dir", state_text, "status"])?;
    assert_eq!(
        status.pointer("/local_service/state"),
        Some(&serde_json::json!("not-installed"))
    );
    assert_eq!(status.pointer("/local_service/level"), Some(&serde_json::json!("note")));
    let doctor = run_json(&["supgang", "--json", "--state-dir", state_text, "doctor"])?;
    let check = doctor
        .get("checks")
        .and_then(serde_json::Value::as_array)
        .and_then(|checks| {
            checks
                .iter()
                .find(|check| check.get("id") == Some(&serde_json::json!("local-service")))
        })
        .ok_or("doctor has no local-service check")?;
    assert_eq!(check.get("status"), Some(&serde_json::json!("note")));

    crate::service_hold::save(&state, "moving house", 1_766_400_000)?;
    let status = run_json(&["supgang", "--json", "--state-dir", state_text, "status"])?;
    assert_eq!(status.get("service"), Some(&serde_json::json!("stopped")));
    assert_eq!(status.pointer("/local_service/state"), Some(&serde_json::json!("held")));
    assert_eq!(
        status.pointer("/local_service/hold/reason"),
        Some(&serde_json::json!("moving house"))
    );
    let mut output = Vec::new();
    let mut error = Vec::new();
    let code = run(
        ["supgang", "--state-dir", state_text, "status"],
        &mut output,
        &mut error,
    );
    assert_eq!(code, std::process::ExitCode::SUCCESS);
    let text = String::from_utf8(output)?;
    assert!(
        text.contains("Service: held: moving house, since 2025-12-22 10:40 UTC"),
        "{text}"
    );
    let doctor = run_json(&["supgang", "--json", "--state-dir", state_text, "doctor"])?;
    let check = doctor
        .get("checks")
        .and_then(serde_json::Value::as_array)
        .and_then(|checks| {
            checks
                .iter()
                .find(|check| check.get("id") == Some(&serde_json::json!("local-service")))
        })
        .ok_or("doctor has no local-service check")?;
    assert_eq!(check.get("status"), Some(&serde_json::json!("ok")));
    assert!(
        check
            .get("detail")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|detail| detail.starts_with("held: moving house")),
        "{check}"
    );

    // An unusable reason is refused before the service manager is touched.
    let mut output = Vec::new();
    let mut error = Vec::new();
    let code = run(
        [
            "supgang",
            "--json",
            "--state-dir",
            state_text,
            "service",
            "stop",
            "--hold",
            " ",
        ],
        &mut output,
        &mut error,
    );
    assert_ne!(code, std::process::ExitCode::SUCCESS);
    assert!(String::from_utf8(output)?.contains("give a reason for the hold"));
    assert_eq!(
        crate::service_hold::load(&state)?.map(|hold| hold.reason),
        Some("moving house".to_owned())
    );
    Ok(())
}
