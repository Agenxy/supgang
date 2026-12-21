use crate::cli::run;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn output(arguments: &[&str]) -> (bool, String) {
    let (mut output, mut error) = (Vec::new(), Vec::new());
    let code = run(arguments.iter().copied(), &mut output, &mut error);
    let text = if output.is_empty() { error } else { output };
    (
        code == std::process::ExitCode::SUCCESS,
        String::from_utf8_lossy(&text).into_owned(),
    )
}

#[test]
fn a_member_without_a_record_can_be_blocked_listed_and_unblocked_while_stopped() -> TestResult {
    let temporary = crate::storage::test_tempdir()?;
    let state_path = temporary.path().join("state");
    let state = crate::state::initialize(&state_path)?;
    let _name = crate::profile::load_or_create(&state_path, state.identity().device.node_id())?;
    drop(state);
    let path = state_path.to_str().ok_or("non-UTF-8 test state")?;
    let member = crate::ids::NodeId::from_bytes([0xab; 32]).to_string();

    let (ok, text) = output(&["supgang", "--state-dir", path, "--json", "block", &member]);
    assert!(ok, "{text}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text)?,
        serde_json::json!({
            "schema": "supgang.block/v1",
            "status": "ok",
            "node_id": member,
            "fingerprint": "abababab",
            "name": null,
            "blocked": true,
            "changed": true,
            "service": "stopped",
        })
    );
    let (ok, text) = output(&["supgang", "--state-dir", path, "blocked"]);
    assert!(
        ok && text.contains("(no record) [abababab]  blocked here since 20"),
        "{text}"
    );
    let (ok, text) = output(&["supgang", "--state-dir", path, "status"]);
    assert!(ok && text.contains("Blocked on this computer: 1"), "{text}");
    let (ok, text) = output(&["supgang", "--state-dir", path, "unblock", &member]);
    assert!(ok && text.starts_with("Unblocked member [abababab]"), "{text}");
    let (ok, text) = output(&["supgang", "--state-dir", path, "blocked"]);
    assert!(ok && text.contains("No member is blocked"), "{text}");
    Ok(())
}

#[test]
fn this_computer_and_unknown_names_are_refused_with_their_codes() -> TestResult {
    let temporary = crate::storage::test_tempdir()?;
    let state_path = temporary.path().join("state");
    let own = crate::state::initialize(&state_path)?.identity().device.node_id();
    let _name = crate::profile::load_or_create(&state_path, own)?;
    let own = own.to_string();
    let path = state_path.to_str().ok_or("non-UTF-8 test state")?;
    for (selector, code) in [(own.as_str(), "selector_invalid"), ("nobody-here", "peer_unknown")] {
        let (ok, text) = output(&["supgang", "--state-dir", path, "--json", "block", selector]);
        let value = serde_json::from_str::<serde_json::Value>(&text)?;
        assert!(
            !ok && value.get("code") == Some(&serde_json::json!(code)),
            "{selector}: {value}"
        );
    }
    assert!(!state_path.join(crate::member_block::FILE_NAME).exists());
    Ok(())
}

#[test]
fn an_older_list_put_back_is_shown_by_blocked_status_and_doctor() -> TestResult {
    let temporary = crate::storage::test_tempdir()?;
    let state_path = temporary.path().join("state");
    let state = crate::state::initialize(&state_path)?;
    let _name = crate::profile::load_or_create(&state_path, state.identity().device.node_id())?;
    drop(state);
    let path = state_path.to_str().ok_or("non-UTF-8 test state")?;
    let list = state_path.join(crate::member_block::FILE_NAME);
    let first = crate::ids::NodeId::from_bytes([0xab; 32]).to_string();
    let second = crate::ids::NodeId::from_bytes([0xcd; 32]).to_string();
    assert!(output(&["supgang", "--state-dir", path, "block", &first]).0);
    let older = std::fs::read(&list)?;
    assert!(output(&["supgang", "--state-dir", path, "block", &second]).0);
    std::fs::write(&list, older)?;

    let warning = crate::settings::LimitFile::BlockedMembers.warning();
    let (ok, text) = output(&["supgang", "--state-dir", path, "--json", "blocked"]);
    let blocked = serde_json::from_str::<serde_json::Value>(&text)?;
    assert!(
        ok && blocked.get("saved_list_warning") == Some(&warning.into()),
        "{text}"
    );
    let (ok, text) = output(&["supgang", "--state-dir", path, "--json", "status"]);
    let status = serde_json::from_str::<serde_json::Value>(&text)?;
    assert!(
        ok && status.get("limit_warnings") == Some(&serde_json::json!([warning])),
        "{text}"
    );
    let (_, text) = output(&["supgang", "--state-dir", path, "--json", "doctor"]);
    let doctor = serde_json::from_str::<serde_json::Value>(&text)?;
    let check = doctor
        .get("checks")
        .and_then(serde_json::Value::as_array)
        .and_then(|checks| {
            checks
                .iter()
                .find(|check| check.get("id") == Some(&"limit-files".into()))
        })
        .ok_or("no limit-files check")?;
    assert_eq!(
        (check.get("status"), check.get("detail")),
        (Some(&"warning".into()), Some(&warning.into()))
    );
    let (ok, text) = output(&["supgang", "--state-dir", path, "blocked"]);
    assert!(
        ok && text.starts_with("Warning: blocked-members.json is not what"),
        "{text}"
    );
    Ok(())
}
