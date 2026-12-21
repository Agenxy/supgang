//! The owner's switch at the vault boundary; sessions are in `service::tests`.

use std::{fs, os::unix::fs::PermissionsExt as _, path::Path};

use crate::{
    agent_keygen_protocol::KeygenRequest,
    agent_sign_protocol::SignRequest,
    ids::NodeId,
    settings, state,
    vault::{
        self, AgentPolicy, VAULT_FILE_NAME, VaultError, keygen_agent, sign,
        tests::{Software, state_directory},
    },
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const LOG: &str = "vault-agent-audit-0000.log";

fn sign_request(nonce: u8) -> SignRequest {
    SignRequest {
        nonce: [nonce; 32],
        purpose: "build".to_owned(),
        context: "build.stage".to_owned(),
        digest: [7; 32],
        expires_at: vault::unix_now() + 60,
    }
}

fn keygen_request(nonce: u8, ssh: bool) -> Result<KeygenRequest, VaultError> {
    let context = if ssh { "ssh.keygen" } else { "build.stage" };
    Ok(KeygenRequest {
        ssh,
        nonce: [nonce; 32],
        purpose: "asked-for".to_owned(),
        note: String::new(),
        policy: AgentPolicy::new(vec![context.to_owned()], None)?,
        expires_at: vault::unix_now() + 60,
    })
}

/// Asks for all three kinds and requires the switch's own refusal of each.
fn all_are_refused(path: &Path, requester: NodeId, nonces: [u8; 3]) -> TestResult {
    let [first, second, third] = nonces;
    let signed = vault::sign_member(path, &Software, requester, &sign_request(first), || true);
    assert!(matches!(signed, Err(VaultError::RemoteSigningOff)));
    let commit = std::sync::Mutex::new(());
    for (nonce, ssh) in [(second, false), (third, true)] {
        let request = keygen_request(nonce, ssh)?;
        let prepared = vault::prepare_member_vault(path, &Software, requester, &request, || true);
        assert!(matches!(prepared, Err(VaultError::RemoteSigningOff)));
        // A request prepared before the owner turned the switch off.
        let created = vault::keygen_member(path, &Software, requester, &request, || true, &commit, None);
        assert!(matches!(created, Err(VaultError::RemoteSigningOff)));
    }
    Ok(())
}

fn records(path: &Path) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    fs::read_to_string(path.join(LOG))?
        .lines()
        .map(|line| Ok(serde_json::from_str(line)?))
        .collect()
}

#[test]
fn off_refuses_and_records_each_kind_and_leaves_local_signing_alone() -> TestResult {
    let (_temporary, path) = state_directory()?;
    let requester = NodeId::from_bytes([9; 32]);
    let policy = AgentPolicy::new(vec!["build.stage".to_owned()], None)?;
    let key = keygen_agent(&path, &Software, "build", "", &policy)?;
    settings::set_remote_signing(&path, false)?;
    let before = records(&path)?.len();

    all_are_refused(&path, requester, [1, 2, 3])?;
    let all = records(&path)?;
    let refused = all.get(before..).ok_or("the audit shrank")?;
    let seen: Vec<_> = refused
        .iter()
        .map(|record| ["action", "requester", "purpose", "context", "fingerprint"].map(|name| record[name].clone()))
        .collect();
    let who = requester.to_string();
    assert_eq!(
        seen,
        [
            ["denied", &who, "build", "build.stage", &key.fingerprint],
            ["denied", &who, "asked-for", "keygen.signing", "unknown"],
            ["denied", &who, "asked-for", "keygen.ssh", "unknown"],
        ]
        .map(|record| record.map(serde_json::Value::from))
    );

    let signed = sign(&path, &Software, "build", "build.stage", &[1; 32])?;
    assert_eq!(signed.identity, key);
    settings::set_remote_signing(&path, true)?;
    let member = state::open_read_only(&path)?.identity().device.node_id();
    vault::sign_member(&path, &Software, member, &sign_request(4), || true)?;
    Ok(())
}

#[test]
fn off_is_recorded_on_a_computer_that_has_no_vault() -> TestResult {
    let (_temporary, path) = state_directory()?;
    settings::set_remote_signing(&path, false)?;
    all_are_refused(&path, NodeId::from_bytes([9; 32]), [1, 2, 3])?;
    assert_eq!(records(&path)?.len(), 3);
    assert!(!path.join(VAULT_FILE_NAME).exists());
    // The audit these refusals began still admits a first key.
    let policy = AgentPolicy::new(vec!["build.stage".to_owned()], None)?;
    keygen_agent(&path, &Software, "build", "", &policy)?;
    sign(&path, &Software, "build", "build.stage", &[1; 32])?;
    Ok(())
}

#[test]
fn unreadable_settings_refuse_members_and_an_ended_session_records_nothing() -> TestResult {
    let (_temporary, path) = state_directory()?;
    let file = path.join(settings::SETTINGS_FILE_NAME);
    fs::write(&file, b"version = ")?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
    all_are_refused(&path, NodeId::from_bytes([9; 32]), [1, 2, 3])?;
    let before = records(&path)?.len();
    let ended = vault::sign_member(&path, &Software, NodeId::from_bytes([9; 32]), &sign_request(4), || {
        false
    });
    assert!(matches!(ended, Err(VaultError::RemoteSigningOff)));
    assert_eq!(records(&path)?.len(), before);
    Ok(())
}

#[test]
fn a_flood_stays_within_the_hourly_bound_and_local_signing_goes_on() -> TestResult {
    let (_temporary, path) = state_directory()?;
    let policy = AgentPolicy::new(vec!["build.stage".to_owned()], None)?;
    keygen_agent(&path, &Software, "build", "", &policy)?;
    settings::set_remote_signing(&path, false)?;
    let before = records(&path)?.len();
    for nonce in 1..=80 {
        let refused = vault::sign_member(
            &path,
            &Software,
            NodeId::from_bytes([9; 32]),
            &sign_request(nonce),
            || true,
        );
        assert!(matches!(refused, Err(VaultError::RemoteSigningOff)));
    }
    assert_eq!(records(&path)?.len() - before, 64);
    sign(&path, &Software, "build", "build.stage", &[1; 32])?;
    Ok(())
}
