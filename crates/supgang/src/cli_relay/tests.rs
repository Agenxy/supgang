use crate::cli::run;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn run_json(arguments: &[&str]) -> Result<(bool, serde_json::Value), Box<dyn std::error::Error>> {
    let mut output = Vec::new();
    let mut error = Vec::new();
    let code = run(arguments.iter().copied(), &mut output, &mut error);
    let text = if output.is_empty() { error } else { output };
    Ok((code == std::process::ExitCode::SUCCESS, serde_json::from_slice(&text)?))
}

#[test]
fn the_root_holder_grants_lists_and_revokes_the_relay_role_offline() -> TestResult {
    let temporary = crate::storage::test_tempdir()?;
    let state_path = temporary.path().join("state");
    let founder = crate::state::initialize(&state_path)?;
    let node = founder.identity().device.node_id().to_string();
    drop(founder);
    let path = state_path.to_str().ok_or("non-UTF8 test state")?;

    let (ok, empty) = run_json(&["supgang", "--state-dir", path, "--json", "relay", "status"])?;
    assert!(ok, "{empty}");
    assert_eq!(empty.get("schema"), Some(&serde_json::json!("supgang.relay-status/v1")));
    assert_eq!(empty.get("serial"), Some(&serde_json::json!(0)));

    let (ok, granted) = run_json(&[
        "supgang",
        "--state-dir",
        path,
        "--json",
        "relay",
        "grant",
        &node,
        "--days",
        "7",
        "--max-flows",
        "4",
        "--max-mbit",
        "10",
    ])?;
    assert!(ok, "{granted}");
    assert_eq!(
        granted.get("schema"),
        Some(&serde_json::json!("supgang.relay-grant/v1"))
    );
    assert_eq!(granted.get("serial"), Some(&serde_json::json!(1)));
    assert_eq!(granted.get("changed"), Some(&serde_json::json!(true)));

    let (ok, status) = run_json(&["supgang", "--state-dir", path, "--json", "relay", "status"])?;
    assert!(ok, "{status}");
    let grants = status
        .get("grants")
        .and_then(serde_json::Value::as_array)
        .ok_or("no grants array")?;
    let [grant] = grants.as_slice() else {
        return Err(format!("expected one grant: {status}").into());
    };
    assert_eq!(grant.get("node_id"), Some(&serde_json::json!(node)));
    assert_eq!(grant.get("current"), Some(&serde_json::json!(true)));
    assert_eq!(grant.get("max_flows"), Some(&serde_json::json!(4)));
    assert_eq!(grant.get("max_bytes_per_second"), Some(&serde_json::json!(1_250_000)));

    // Out-of-range limits and a computer that is not a member are refused.
    let (ok, _) = run_json(&[
        "supgang",
        "--state-dir",
        path,
        "--json",
        "relay",
        "grant",
        &node,
        "--max-flows",
        "33",
    ])?;
    assert!(!ok);
    let stranger = "ab".repeat(32);
    let (ok, refused) = run_json(&["supgang", "--state-dir", path, "--json", "relay", "grant", &stranger])?;
    assert!(!ok, "{refused}");

    let (ok, revoked) = run_json(&["supgang", "--state-dir", path, "--json", "relay", "revoke", &node])?;
    assert!(ok, "{revoked}");
    assert_eq!(revoked.get("serial"), Some(&serde_json::json!(2)));
    let (ok, status) = run_json(&["supgang", "--state-dir", path, "--json", "relay", "status"])?;
    assert!(ok, "{status}");
    assert_eq!(status.get("grants"), Some(&serde_json::json!([])));
    Ok(())
}
