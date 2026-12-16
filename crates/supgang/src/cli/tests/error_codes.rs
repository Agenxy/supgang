//! The stable `code` of `supgang --json resolve` failures, the contract in
//! docs/integration/error-codes.md.

use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::ExitCode,
};

use serde_json::{Value, json};

use super::{run_json, write_endpoints};
use crate::control::{CONTROL_SOCKET_FILE_NAME, ControlReply, ErrorCode};

type Error = Box<dyn std::error::Error>;

/// Runs a command that must fail and returns its JSON error envelope.
fn run_failure(arguments: &[&str]) -> Result<Value, Error> {
    let mut output = Vec::new();
    let mut error = Vec::new();
    let code = crate::cli::run(arguments.iter().copied(), &mut output, &mut error);
    if code == ExitCode::SUCCESS {
        return Err(format!("command {arguments:?} succeeded").into());
    }
    Ok(serde_json::from_slice(&output)?)
}

fn resolve_failure(state: &str, selector: &str) -> Result<Value, Error> {
    run_failure(&["supgang", "--json", "--state-dir", state, "resolve", selector])
}

/// A v1 envelope whose message is still there for people, with this code.
fn assert_code(envelope: &Value, code: &str) {
    assert_eq!(envelope.get("schema"), Some(&json!("supgang.error/v1")), "{envelope}");
    assert_eq!(envelope.get("status"), Some(&json!("error")), "{envelope}");
    assert!(
        envelope
            .get("error")
            .and_then(Value::as_str)
            .is_some_and(|message| !message.is_empty()),
        "{envelope}"
    );
    assert_eq!(envelope.get("code"), Some(&json!(code)), "{envelope}");
}

fn path_text(path: &Path) -> Result<&str, Error> {
    path.to_str().ok_or_else(|| "temporary path was not UTF-8".into())
}

/// A founder that knows one other member, `HomeServer`, by its signed
/// contact. Returns the founder's state directory and the member's node ID.
fn hive_with_one_member(directory: &Path) -> Result<(String, String), Error> {
    let founder = directory.join("founder");
    let joiner = directory.join("joiner");
    let request = directory.join("join.request");
    let bundle = directory.join("join.bundle");
    let contact = directory.join("joiner.contact");
    let endpoints = directory.join("joiner.endpoints.json");
    let (founder_text, joiner_text) = (path_text(&founder)?, path_text(&joiner)?);
    let initialized = run_json(&["supgang", "--json", "--state-dir", founder_text, "init"])?;
    let requested = run_json(&[
        "supgang",
        "--json",
        "--state-dir",
        joiner_text,
        "join-request",
        path_text(&request)?,
    ])?;
    let node_id = requested
        .get("node_id")
        .and_then(Value::as_str)
        .ok_or("request node id missing")?
        .to_owned();
    let hive = initialized
        .get("hive_id")
        .and_then(Value::as_str)
        .ok_or("founder hive id missing")?;
    run_json(&[
        "supgang",
        "--json",
        "--state-dir",
        founder_text,
        "invite",
        path_text(&request)?,
        path_text(&bundle)?,
        "--expect-node",
        &node_id,
    ])?;
    run_json(&[
        "supgang",
        "--json",
        "--state-dir",
        joiner_text,
        "join",
        path_text(&bundle)?,
        "--expect-hive",
        hive,
    ])?;
    run_json(&[
        "supgang",
        "--json",
        "--state-dir",
        joiner_text,
        "name",
        "set",
        "HomeServer",
    ])?;
    write_endpoints(&endpoints, "127.0.0.1:4433", "local")?;
    run_json(&[
        "supgang",
        "--json",
        "--state-dir",
        joiner_text,
        "publish",
        path_text(&contact)?,
        "--endpoints",
        path_text(&endpoints)?,
    ])?;
    run_json(&[
        "supgang",
        "--json",
        "--state-dir",
        founder_text,
        "import",
        path_text(&contact)?,
    ])?;
    Ok((founder_text.to_owned(), node_id))
}

/// A stand-in local service that answers one request with `reply`.
fn answer_once(state: &Path, reply: &ControlReply) -> Result<std::thread::JoinHandle<std::io::Result<()>>, Error> {
    let socket = state.join(CONTROL_SOCKET_FILE_NAME);
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    let body = serde_json::to_vec(reply)?;
    Ok(std::thread::spawn(move || {
        let (mut stream, _) = listener.accept()?;
        let mut header = [0_u8; 4];
        stream.read_exact(&mut header)?;
        let mut request = vec![0_u8; usize::try_from(u32::from_be_bytes(header)).unwrap_or(0).min(64 * 1024)];
        stream.read_exact(&mut request)?;
        stream.write_all(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes())?;
        stream.write_all(&body)
    }))
}

#[test]
fn resolve_codes_a_selector_that_matches_no_computer_and_one_that_is_malformed() -> Result<(), Error> {
    let directory = crate::storage::test_tempdir()?;
    let state = directory.path().join("state");
    let state_text = path_text(&state)?;
    run_json(&["supgang", "--json", "--state-dir", state_text, "init"])?;
    assert_code(&resolve_failure(state_text, "nothing-like-this")?, "peer_unknown");
    assert_code(&resolve_failure(state_text, &"ab".repeat(32))?, "peer_unknown");
    assert_code(&resolve_failure(state_text, "x")?, "selector_invalid");
    Ok(())
}

#[test]
fn resolve_codes_ambiguity_revocation_and_a_removed_gang_name() -> Result<(), Error> {
    let directory = crate::storage::test_tempdir()?;
    let (founder, node_id) = hive_with_one_member(directory.path())?;
    let founder = founder.as_str();

    // Two computers now claim the same self-chosen name.
    run_json(&["supgang", "--json", "--state-dir", founder, "name", "set", "HomeServer"])?;
    assert_code(&resolve_failure(founder, "HomeServer")?, "selector_ambiguous");

    run_json(&[
        "supgang",
        "--json",
        "--state-dir",
        founder,
        "gang-name",
        "set",
        "office",
        &node_id,
    ])?;
    run_json(&[
        "supgang",
        "--json",
        "--state-dir",
        founder,
        "gang-name",
        "remove",
        "office",
    ])?;
    // A computer holds one gang name at a time; it takes a new one.
    run_json(&[
        "supgang",
        "--json",
        "--state-dir",
        founder,
        "gang-name",
        "set",
        "attic",
        &node_id,
    ])?;
    assert_code(&resolve_failure(founder, "office")?, "gang_name_removed");

    run_json(&["supgang", "--json", "--state-dir", founder, "revoke", &node_id])?;
    assert_code(&resolve_failure(founder, &node_id)?, "peer_revoked");
    assert_code(&resolve_failure(founder, "attic")?, "peer_revoked");
    Ok(())
}

#[test]
fn a_stale_record_is_coded_apart_from_an_unknown_or_revoked_peer() -> Result<(), Error> {
    let directory = crate::storage::test_tempdir()?;
    let (founder, node_id) = hive_with_one_member(directory.path())?;
    let founder = Path::new(&founder);
    let local_state = crate::state::open_read_only(founder)?;
    let peers = crate::peer_directory::PeerDirectory::open_read_only(
        founder,
        local_state.identity().root_verifying_key,
        local_state.identity().device.node_id(),
        local_state.revocations(),
    )?;
    let node: crate::ids::NodeId = node_id.parse()?;
    let class = |at: u64, node| {
        crate::cli_peer::resolve_from_directory(&peers, node, at)
            .err()
            .map(|failure| failure.class)
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    assert_eq!(class(now, node), None);
    assert_eq!(
        class(u64::MAX, node),
        Some(Some(crate::error_class::ErrorClass::PeerRecordUnavailable))
    );
    assert_eq!(
        class(now, crate::ids::NodeId::from_bytes([9; 32])),
        Some(Some(crate::error_class::ErrorClass::PeerUnknown))
    );
    Ok(())
}

#[test]
fn resolve_codes_this_computers_own_service_and_state_as_local_faults() -> Result<(), Error> {
    let directory = crate::storage::test_tempdir()?;
    let state = directory.path().join("state");
    let state_text = path_text(&state)?;
    run_json(&["supgang", "--json", "--state-dir", state_text, "init"])?;
    run_json(&["supgang", "--json", "--state-dir", state_text, "name", "set", "Founder"])?;
    // This computer resolves itself only through its running service.
    assert_code(&resolve_failure(state_text, "Founder")?, "service_unavailable");

    fs::set_permissions(&state, fs::Permissions::from_mode(0o755))?;
    let unsafe_state = resolve_failure(state_text, "Founder");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700))?;
    assert_code(&unsafe_state?, "local_state_invalid");
    Ok(())
}

#[test]
fn resolve_carries_the_services_coded_refusal_into_the_envelope() -> Result<(), Error> {
    let directory = crate::storage::test_tempdir()?;
    let state = directory.path().join("state");
    let state_text = path_text(&state)?;
    run_json(&["supgang", "--json", "--state-dir", state_text, "init"])?;
    let selector = "cd".repeat(32);
    for (code, expected) in [
        (ErrorCode::ServiceBusy, "service_busy"),
        (ErrorCode::ServiceStopping, "service_unavailable"),
        (ErrorCode::PeerUnknown, "peer_unknown"),
        (ErrorCode::Revoked, "peer_revoked"),
        (ErrorCode::RecordUnavailable, "peer_record_unavailable"),
    ] {
        let service = answer_once(&state, &ControlReply::coded(code, "refused for this test"))?;
        let envelope = resolve_failure(state_text, &selector);
        service.join().map_err(|_| "stand-in service panicked")??;
        fs::remove_file(state.join(CONTROL_SOCKET_FILE_NAME))?;
        assert_code(&envelope?, expected);
    }
    // A refusal without a code, as an older service sends, has no `code`.
    let service = answer_once(&state, &ControlReply::error("refused for this test".to_owned()))?;
    let envelope = resolve_failure(state_text, &selector);
    service.join().map_err(|_| "stand-in service panicked")??;
    let envelope = envelope?;
    assert_eq!(envelope.get("schema"), Some(&json!("supgang.error/v1")));
    assert!(envelope.get("code").is_none(), "{envelope}");
    Ok(())
}

#[test]
fn resolve_codes_a_service_that_accepts_but_never_answers() -> Result<(), Error> {
    let directory = crate::storage::test_tempdir()?;
    let state = directory.path().join("state");
    let state_text = path_text(&state)?;
    run_json(&["supgang", "--json", "--state-dir", state_text, "init"])?;
    let socket = state.join(CONTROL_SOCKET_FILE_NAME);
    let _silent = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    assert_code(&resolve_failure(state_text, &"ef".repeat(32))?, "service_unresponsive");
    Ok(())
}
