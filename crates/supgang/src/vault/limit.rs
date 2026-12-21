//! Permanent narrowing of the members an agent-purpose key signs for.

use std::path::Path;

use ed25519_dalek::SigningKey;
use zeroize::Zeroizing;

use super::{
    AgentPolicy, Document, Enclave, Entry, Kind, Lock, SealMetadata, VERSION, VaultError,
    agent_audit::{self, Change, KeyState},
    append_audit, load, open, save, seal_entry, signing, validate_name,
};
use crate::{ids::NodeId, storage::validate_directory};

/// What the vault holds now and would hold after the change, for the owner to
/// confirm. [`limit_members`] applies exactly this, or refuses.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberLimit {
    name: String,
    identity: signing::SigningPublic,
    current: AgentPolicy,
    limited: AgentPolicy,
    step: Step,
}

/// What is left to do, given how far an earlier attempt came.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    /// The key already has exactly this list.
    Nothing,
    /// The vault holds the new list; only its activation is missing.
    Activate,
    /// Replace the list in the vault. `reserved` if the audit already says so.
    Reseal { reserved: bool },
    /// The vault file is older than a finished change to this exact list.
    Restore,
}

impl MemberLimit {
    /// The key's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The key's public identity, which the change keeps.
    #[must_use]
    pub const fn identity(&self) -> &signing::SigningPublic {
        &self.identity
    }

    /// Members the vault file names now, or `None` for every current member.
    #[must_use]
    pub fn current(&self) -> Option<&[NodeId]> {
        self.current.members()
    }

    /// The only members the key signs for afterwards.
    #[must_use]
    pub fn limited(&self) -> &[NodeId] {
        self.limited.members().unwrap_or_default()
    }

    /// Whether anything is left to change.
    #[must_use]
    pub fn changes(&self) -> bool {
        self.step != Step::Nothing
    }
}

/// Checks a permanent change of the named key's member list and says what it
/// would do. Writes nothing.
///
/// # Errors
/// Refuses a wrong fingerprint, a key without an agent policy, a list that
/// adds a member, leaves out this computer, is empty or names someone who is
/// not a current member, a computer without the hive root, an unusable vault
/// or audit, and an audit without room for the change and a signature after it.
pub fn preview_member_limit(
    state_directory: &Path,
    name: &str,
    expected_fingerprint: &str,
    members: &[NodeId],
) -> Result<MemberLimit, VaultError> {
    validate_name(name)?;
    let requester = signing::current_member(state_directory)?;
    let directory = validate_directory(state_directory)?;
    let document = load(&directory)?.ok_or_else(|| VaultError::NotFound(name.to_owned()))?;
    let (_, entry) = find(&document, name)?;
    plan(
        state_directory,
        &directory,
        entry,
        expected_fingerprint,
        members,
        requester,
    )
}

/// Applies a confirmed [`MemberLimit`].
///
/// The key pair, contexts, name and note stay; there is no way back to a longer
/// list. A change interrupted before the vault is written leaves the key as it
/// was. One interrupted later leaves it unusable for everyone, until the same
/// change is run again. The audit keeps the room to finish it.
///
/// # Errors
/// Refuses if anything the owner confirmed has changed since, and fails as
/// [`preview_member_limit`] and the enclave and storage do.
pub fn limit_members(state_directory: &Path, enclave: &dyn Enclave, confirmed: &MemberLimit) -> Result<(), VaultError> {
    limit_with_authority(state_directory, enclave, confirmed, &|| {
        signing::current_member(state_directory)
    })
}

fn limit_with_authority(
    state_directory: &Path,
    enclave: &dyn Enclave,
    confirmed: &MemberLimit,
    authorize: &dyn Fn() -> Result<NodeId, VaultError>,
) -> Result<(), VaultError> {
    let requester = authorize()?;
    let still_authorized = || match authorize()? {
        current if current == requester => Ok(()),
        _ => Err(VaultError::MemberAuthority),
    };
    let (directory, _lock) = Lock::acquire(state_directory)?;
    let name = confirmed.name.as_str();
    let mut document = load(&directory)?.ok_or_else(|| VaultError::NotFound(name.to_owned()))?;
    let (index, entry) = find(&document, name)?;
    let current = plan(
        state_directory,
        &directory,
        entry,
        &confirmed.identity.fingerprint,
        confirmed.limited(),
        requester,
    )?;
    if current != *confirmed {
        return Err(VaultError::MemberLimitChanged);
    }
    if confirmed.step == Step::Nothing {
        return Ok(());
    }
    let policy = confirmed.limited.encode()?;
    let public_key = &confirmed.identity.public_key;
    append_audit(&directory, "read", name, Some("member-limit")).map_err(|_| VaultError::Audit)?;
    if let Step::Reseal { .. } | Step::Restore = confirmed.step {
        let resealed = reseal(enclave, &document, entry, &policy, public_key)?;
        *document.entries.get_mut(index).ok_or(VaultError::Corrupt)? = resealed;
        document.version = VERSION;
        still_authorized()?;
        if confirmed.step == (Step::Reseal { reserved: false }) {
            agent_audit::limit_reserved(&directory, requester, name, &policy, public_key)?;
        }
        save(&directory, &document)?;
    } else {
        drop(open_checked(enclave, &document, entry, public_key)?);
    }
    if confirmed.step != Step::Restore {
        still_authorized()?;
        agent_audit::limit_activated(&directory, requester, name, &policy, public_key)?;
    }
    Ok(())
}

fn find<'a>(document: &'a Document, name: &str) -> Result<(usize, &'a Entry), VaultError> {
    document
        .entries
        .iter()
        .enumerate()
        .find(|(_, entry)| entry.name == name)
        .ok_or_else(|| VaultError::NotFound(name.to_owned()))
}

fn plan(
    state_directory: &Path,
    directory: &Path,
    entry: &Entry,
    expected_fingerprint: &str,
    members: &[NodeId],
    requester: NodeId,
) -> Result<MemberLimit, VaultError> {
    if entry.kind != Kind::SigningEd25519 {
        return Err(VaultError::NotSigningKey);
    }
    let public_key = entry.signing_public.ok_or(VaultError::Corrupt)?;
    let fingerprint = signing::fingerprint(&public_key);
    if fingerprint != expected_fingerprint {
        return Err(VaultError::AgentFingerprintMismatch);
    }
    let current_bytes = entry.policy.as_deref().ok_or(VaultError::MemberLimitNeedsPolicy)?;
    let current = AgentPolicy::decode(current_bytes)?;
    let mut members = members.to_vec();
    members.sort_unstable();
    members.dedup();
    let limited = AgentPolicy::new(current.contexts().to_vec(), Some(members))?;
    let limited_bytes = limited.encode()?;
    for member in limited.members().unwrap_or_default() {
        if !current.admits_member(*member) {
            return Err(VaultError::MemberLimitWidens(*member));
        }
        signing::current_member_for(state_directory, *member).map_err(|_| VaultError::MemberLimitUnknown(*member))?;
    }
    // A key made for another member may never have signed here.
    if current.admits_member(requester) && !limited.admits_member(requester) {
        return Err(VaultError::MemberLimitExcludesSelf);
    }
    let states = agent_audit::key_states(directory, &entry.name, &public_key)?;
    let state = |policy: &[u8]| states.get(&agent_audit::policy_digest(policy)).copied();
    let step = match (state(current_bytes), state(&limited_bytes)) {
        (Some(KeyState::Active), _) if current == limited => Step::Nothing,
        (Some(KeyState::LimitPending), _) if current == limited => Step::Activate,
        (Some(KeyState::Retired), Some(KeyState::Active)) => Step::Restore,
        (Some(KeyState::Retired), _) => return Err(VaultError::AgentPolicyReplaced),
        (Some(KeyState::Active | KeyState::LimitPending), Some(KeyState::LimitPending)) => {
            Step::Reseal { reserved: true }
        }
        (Some(KeyState::Active | KeyState::LimitPending), None | Some(KeyState::CreationPending)) => {
            Step::Reseal { reserved: false }
        }
        _ => return Err(VaultError::AgentAudit),
    };
    // A key that signs now must still sign afterwards. One that an unfinished
    // change stopped only needs that change finished.
    let signs_in = match state(current_bytes) {
        Some(KeyState::Active) => limited.contexts(),
        _ => &[],
    };
    match step {
        Step::Nothing | Step::Restore => {}
        Step::Reseal { reserved: false } => {
            agent_audit::require_room(directory, &entry.name, &public_key, Change::Limit, signs_in)?;
        }
        Step::Reseal { reserved: true } | Step::Activate => {
            agent_audit::require_room(directory, &entry.name, &public_key, Change::Activation, signs_in)?;
        }
    }
    Ok(MemberLimit {
        name: entry.name.clone(),
        identity: signing::SigningPublic {
            public_key,
            fingerprint,
        },
        current,
        limited,
        step,
    })
}

/// Seals the same seed under `policy`, and proves that the new entry opens to
/// the same key before anything is written.
fn reseal(
    enclave: &dyn Enclave,
    document: &Document,
    entry: &Entry,
    policy: &[u8],
    public_key: &[u8; 32],
) -> Result<Entry, VaultError> {
    let seed = open_checked(enclave, document, entry, public_key)?;
    let resealed = seal_entry(
        &document.public,
        &entry.name,
        &entry.note,
        entry.stored_at,
        &seed,
        SealMetadata {
            kind: entry.kind,
            signing_public: entry.signing_public,
            lms_public: None,
            lms_next_q: None,
            remote_creator: entry.remote_creator,
            presence_digest: None,
        },
        Some(policy),
    )?;
    drop(seed);
    drop(open_checked(enclave, document, &resealed, public_key)?);
    Ok(resealed)
}

/// Opens a signing key and refuses one that is not `public_key`.
fn open_checked(
    enclave: &dyn Enclave,
    document: &Document,
    entry: &Entry,
    public_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let shared = enclave.agree(&document.key, &entry.ephemeral)?;
    let seed = open(&shared, &document.public, entry)?;
    let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(seed.as_slice().try_into().map_err(|_| VaultError::Corrupt)?);
    if entry.signing_public != Some(*public_key)
        || SigningKey::from_bytes(&bytes).verifying_key().to_bytes() != *public_key
    {
        return Err(VaultError::Corrupt);
    }
    Ok(seed)
}

#[cfg(test)]
mod tests;
