use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
};

use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use super::{MemberLimit, limit_members, limit_with_authority, preview_member_limit};
use crate::{
    agent_sign_protocol::SignRequest,
    ids::NodeId,
    membership::MembershipRoles,
    state,
    vault::{
        self, AgentPolicy, Enclave, VAULT_FILE_NAME, VaultError, keygen, keygen_agent, list, migrate_agent_policy,
        sign, sign_member,
        signing::SigningPublic,
        tests::{Software, state_directory},
    },
};

mod room;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const LOG: &str = "vault-agent-audit-0000.log";

/// The root computer with two more members and one key for all of them.
struct Hive {
    _temporary: tempfile::TempDir,
    path: PathBuf,
    local: NodeId,
    first: NodeId,
    second: NodeId,
    key: SigningPublic,
}

impl Hive {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let (temporary, path) = state_directory()?;
        let mut state = state::open(&path)?;
        let local = state.identity().device.node_id();
        let mut members = Vec::new();
        for _ in 0..2 {
            let mut seed = [0; 32];
            getrandom::fill(&mut seed)?;
            let device = SigningKey::from_bytes(&seed).verifying_key();
            let now = vault::unix_now();
            state.issue_membership(&device, MembershipRoles::DEVICE, seed, now, now + 3600)?;
            members.push(NodeId::from_verifying_key(&device.to_bytes()));
        }
        drop(state);
        let policy = AgentPolicy::new(vec!["build.stage".to_owned()], None)?;
        let key = keygen_agent(&path, &Software, "build", "a note", &policy)?;
        let [first, second] = members.try_into().map_err(|_| "two members")?;
        Ok(Self {
            _temporary: temporary,
            path,
            local,
            first,
            second,
            key,
        })
    }

    fn preview(&self, members: &[NodeId]) -> Result<MemberLimit, VaultError> {
        preview_member_limit(&self.path, "build", &self.key.fingerprint, members)
    }

    fn limit(&self, members: &[NodeId]) -> Result<(), VaultError> {
        limit_members(&self.path, &Software, &self.preview(members)?)
    }

    /// Fails the authority check number `allowed` and all later ones.
    fn interrupted(&self, members: &[NodeId], allowed: usize) -> Result<(), VaultError> {
        let checks = AtomicUsize::new(0);
        limit_with_authority(&self.path, &Software, &self.preview(members)?, &|| {
            if checks.fetch_add(1, Ordering::SeqCst) < allowed {
                Ok(self.local)
            } else {
                Err(VaultError::MemberAuthority)
            }
        })
    }

    fn signs_locally(&self) -> Result<(), VaultError> {
        verify(
            &self.key,
            &sign(&self.path, &Software, "build", "build.stage", &[1; 32])?,
        )
    }

    fn signs_for(&self, member: NodeId) -> Result<(), VaultError> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(std::io::Error::other)?;
        let request = SignRequest {
            nonce,
            purpose: "build".to_owned(),
            context: "build.stage".to_owned(),
            digest: [1; 32],
            expires_at: vault::unix_now() + 60,
        };
        verify(
            &self.key,
            &sign_member(&self.path, &Software, member, &request, || true)?,
        )
    }

    fn vault_file(&self) -> std::io::Result<Vec<u8>> {
        fs::read(self.path.join(VAULT_FILE_NAME))
    }

    fn audited(&self, action: &str) -> std::io::Result<usize> {
        Ok(fs::read_to_string(self.path.join(LOG))?
            .matches(&format!("\"action\":\"{action}\""))
            .count())
    }
}

/// Requires the same key as before and a signature that verifies under it.
fn verify(key: &SigningPublic, signed: &vault::SignedDigest) -> Result<(), VaultError> {
    assert_eq!(signed.identity, *key);
    if vault::verify_signed("build.stage", &[1; 32], &key.public_key, &signed.signature) {
        Ok(())
    } else {
        Err(VaultError::Corrupt)
    }
}

#[test]
fn a_list_only_gets_shorter_and_the_key_stays_the_same() -> TestResult {
    let hive = Hive::new()?;
    let before = list(&hive.path)?;
    hive.signs_for(hive.first)?;
    hive.signs_for(hive.second)?;

    let preview = hive.preview(&[hive.first, hive.local, hive.first])?;
    assert_eq!(preview.current(), None);
    assert!(preview.changes());
    limit_members(&hive.path, &Software, &preview)?;
    hive.signs_locally()?;
    hive.signs_for(hive.first)?;
    assert!(matches!(
        hive.signs_for(hive.second),
        Err(VaultError::AgentPolicyDenied)
    ));

    for wider in [vec![hive.local, hive.second], vec![hive.local, hive.first, hive.second]] {
        assert!(
            matches!(hive.preview(&wider), Err(VaultError::MemberLimitWidens(node)) if node == hive.second),
            "{wider:?}"
        );
    }
    let file = hive.vault_file()?;
    let again = hive.preview(&[hive.local, hive.first])?;
    assert!(!again.changes());
    limit_members(&hive.path, &Software, &again)?;
    assert_eq!(hive.vault_file()?, file);

    hive.limit(&[hive.local])?;
    hive.signs_locally()?;
    for member in [hive.first, hive.second] {
        assert!(matches!(hive.signs_for(member), Err(VaultError::AgentPolicyDenied)));
    }
    let after = list(&hive.path)?;
    assert_eq!(format!("{before:?}"), format!("{after:?}"));
    assert_eq!(
        (hive.audited("limit-reserved")?, hive.audited("limit-activated")?),
        (2, 2)
    );
    Ok(())
}

#[test]
fn unusable_lists_and_keys_are_refused_without_a_change() -> TestResult {
    let hive = Hive::new()?;
    let legacy = keygen(&hive.path, &Software, "legacy", "")?;
    let revoked = hive.second;
    state::open(&hive.path)?.revoke(revoked, vault::unix_now())?;
    let (file, log) = (hive.vault_file()?, fs::read(hive.path.join(LOG))?);
    let stranger = NodeId::from_bytes([7; 32]);

    assert!(matches!(hive.preview(&[]), Err(VaultError::InvalidAgentPolicy)));
    for unknown in [stranger, revoked] {
        assert!(matches!(
            hive.preview(&[hive.local, unknown]),
            Err(VaultError::MemberLimitUnknown(node)) if node == unknown
        ));
    }
    assert!(matches!(
        hive.preview(&[hive.first]),
        Err(VaultError::MemberLimitExcludesSelf)
    ));
    assert!(matches!(
        preview_member_limit(&hive.path, "build", &legacy.fingerprint, &[hive.local]),
        Err(VaultError::AgentFingerprintMismatch)
    ));
    assert!(matches!(
        preview_member_limit(&hive.path, "legacy", &legacy.fingerprint, &[hive.local]),
        Err(VaultError::MemberLimitNeedsPolicy)
    ));
    assert_eq!(hive.vault_file()?, file);
    assert_eq!(fs::read(hive.path.join(LOG))?, log);
    Ok(())
}

#[test]
fn a_change_after_the_confirmation_is_refused() -> TestResult {
    let hive = Hive::new()?;
    let confirmed = hive.preview(&[hive.local])?;
    hive.limit(&[hive.local, hive.first])?;
    let file = hive.vault_file()?;
    assert!(matches!(
        limit_members(&hive.path, &Software, &confirmed),
        Err(VaultError::MemberLimitChanged)
    ));
    assert_eq!(hive.vault_file()?, file);
    Ok(())
}

#[test]
fn an_interruption_before_the_vault_is_written_changes_nothing() -> TestResult {
    let hive = Hive::new()?;
    let file = hive.vault_file()?;
    let members = [hive.local, hive.first];
    // Before the audit reservation.
    assert!(matches!(
        hive.interrupted(&members, 1),
        Err(VaultError::MemberAuthority)
    ));
    assert_eq!(hive.audited("limit-reserved")?, 0);
    // After the reservation, before the vault is replaced.
    let policy = AgentPolicy::new(vec!["build.stage".to_owned()], Some(sorted(&members)))?.encode()?;
    vault::agent_audit::limit_reserved(&hive.path, hive.local, "build", &policy, &hive.key.public_key)?;
    assert_eq!(hive.vault_file()?, file);
    hive.signs_locally()?;
    hive.signs_for(hive.second)?;
    // The retry uses the reservation it already has.
    hive.limit(&members)?;
    assert_eq!(
        (hive.audited("limit-reserved")?, hive.audited("limit-activated")?),
        (1, 1)
    );
    hive.signs_for(hive.first)?;
    assert!(hive.signs_for(hive.second).is_err());
    Ok(())
}

#[test]
fn an_interruption_before_activation_refuses_everyone_until_it_is_finished() -> TestResult {
    let hive = Hive::new()?;
    let members = [hive.local, hive.first];
    assert!(matches!(
        hive.interrupted(&members, 2),
        Err(VaultError::MemberAuthority)
    ));
    assert!(matches!(hive.signs_locally(), Err(VaultError::MemberLimitUnfinished)));
    let denied = hive.audited("denied")?;
    assert!(matches!(
        hive.signs_for(hive.first),
        Err(VaultError::MemberLimitUnfinished)
    ));
    assert_eq!(hive.audited("denied")?, denied + 1);
    assert!(matches!(
        hive.preview(&[hive.local, hive.second]),
        Err(VaultError::MemberLimitWidens(_))
    ));
    hive.limit(&members)?;
    assert_eq!(
        (hive.audited("limit-reserved")?, hive.audited("limit-activated")?),
        (1, 1)
    );
    hive.signs_locally()?;
    hive.signs_for(hive.first)?;
    Ok(())
}

#[test]
fn an_unfinished_change_can_be_shortened_further_or_left_for_another_list() -> TestResult {
    let hive = Hive::new()?;
    assert!(hive.interrupted(&[hive.local, hive.first], 2).is_err());
    hive.limit(&[hive.local])?;
    hive.signs_locally()?;
    assert!(matches!(hive.signs_for(hive.first), Err(VaultError::AgentPolicyDenied)));

    // A reservation that never reached the vault does not block that list later.
    let hive = Hive::new()?;
    let policy = AgentPolicy::new(vec!["build.stage".to_owned()], Some(vec![hive.local]))?.encode()?;
    vault::agent_audit::limit_reserved(&hive.path, hive.local, "build", &policy, &hive.key.public_key)?;
    hive.limit(&[hive.local, hive.first])?;
    hive.limit(&[hive.local])?;
    hive.signs_locally()?;
    Ok(())
}

#[test]
fn an_older_vault_file_is_refused_and_can_only_return_to_the_current_list() -> TestResult {
    let hive = Hive::new()?;
    let file = hive.path.join(VAULT_FILE_NAME);
    let unlimited = hive.vault_file()?;
    hive.limit(&[hive.local, hive.first])?;
    hive.limit(&[hive.local])?;

    fs::write(&file, &unlimited)?;
    assert!(matches!(hive.signs_locally(), Err(VaultError::AgentPolicyReplaced)));
    let denied = hive.audited("denied")?;
    for member in [hive.first, hive.second] {
        assert!(matches!(hive.signs_for(member), Err(VaultError::AgentPolicyReplaced)));
    }
    assert_eq!(hive.audited("denied")?, denied + 2);
    // Not even to a list that was once in force.
    assert!(matches!(
        hive.preview(&[hive.local, hive.first]),
        Err(VaultError::AgentPolicyReplaced)
    ));
    let events = hive.audited("limit-activated")?;
    hive.limit(&[hive.local])?;
    assert_eq!(hive.audited("limit-activated")?, events);
    hive.signs_locally()?;
    assert!(hive.signs_for(hive.first).is_err());
    Ok(())
}

#[test]
fn a_file_from_before_the_policy_cannot_be_migrated_around_the_limit() -> TestResult {
    let (_temporary, path) = state_directory()?;
    let key = keygen(&path, &Software, "build", "")?;
    let file = path.join(VAULT_FILE_NAME);
    let original = fs::read(&file)?;
    let everyone = AgentPolicy::new(vec!["build.stage".to_owned()], None)?;
    migrate_agent_policy(&path, &Software, "build", &key.fingerprint, &everyone)?;
    let local = state::open_read_only(&path)?.identity().device.node_id();
    let limit = preview_member_limit(&path, "build", &key.fingerprint, &[local])?;
    limit_members(&path, &Software, &limit)?;
    assert!(matches!(
        migrate_agent_policy(&path, &Software, "build", &key.fingerprint, &everyone),
        Err(VaultError::AgentPolicyAlreadySet)
    ));

    fs::write(&file, &original)?;
    let other = AgentPolicy::new(vec!["build.release".to_owned()], None)?;
    for policy in [&everyone, &other] {
        assert!(matches!(
            migrate_agent_policy(&path, &Software, "build", &key.fingerprint, policy),
            Err(VaultError::AgentPolicyAlreadySet)
        ));
    }
    assert_eq!(fs::read(&file)?, original);
    Ok(())
}

/// An enclave whose agreement number `wrong` returns another secret.
struct Faulty {
    calls: AtomicUsize,
    wrong: usize,
}

impl Enclave for Faulty {
    fn generate(&self) -> Result<(crate::device_key::custody::SealedKey, [u8; 33]), VaultError> {
        Software.generate()
    }
    fn generate_presence(&self) -> Result<(crate::device_key::custody::SealedKey, [u8; 33]), VaultError> {
        Software.generate_presence()
    }
    fn agree(
        &self,
        sealed: &crate::device_key::custody::SealedKey,
        peer: &[u8; 33],
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let mut secret = Software.agree(sealed, peer)?;
        if self.calls.fetch_add(1, Ordering::SeqCst) == self.wrong {
            secret.iter_mut().for_each(|byte| *byte ^= 1);
        }
        Ok(secret)
    }
    fn agree_presence(
        &self,
        _sealed: &crate::device_key::custody::SealedKey,
        _peer: &[u8; 33],
        _reason: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Err(VaultError::Corrupt)
    }
}

#[test]
fn a_resealed_key_that_does_not_open_again_never_replaces_the_vault() -> TestResult {
    let hive = Hive::new()?;
    let file = hive.vault_file()?;
    for wrong in [0, 1] {
        let enclave = Faulty {
            calls: AtomicUsize::new(0),
            wrong,
        };
        let refused = limit_members(&hive.path, &enclave, &hive.preview(&[hive.local])?);
        assert!(matches!(refused, Err(VaultError::Corrupt)));
        assert_eq!(enclave.calls.load(Ordering::SeqCst), wrong + 1);
    }
    assert_eq!(hive.vault_file()?, file);
    assert_eq!(hive.audited("limit-reserved")?, 0);
    hive.signs_for(hive.first)?;
    Ok(())
}

#[test]
fn only_the_vault_and_its_audits_change() -> TestResult {
    let hive = Hive::new()?;
    let before = snapshot(&hive.path)?;
    hive.limit(&[hive.local])?;
    let after = snapshot(&hive.path)?;
    let changed: Vec<_> = after
        .iter()
        .filter(|entry| !before.contains(entry))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        changed,
        [
            LOG,
            "vault-agent-audit.head",
            "vault-audit.lock",
            "vault-audit.log",
            VAULT_FILE_NAME,
        ]
    );
    Ok(())
}

fn snapshot(path: &Path) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            files.push((
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path())?,
            ));
        }
    }
    files.sort();
    Ok(files)
}

fn sorted(members: &[NodeId]) -> Vec<NodeId> {
    let mut members = members.to_vec();
    members.sort_unstable();
    members
}
