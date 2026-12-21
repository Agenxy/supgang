//! Bounded audit reservations and activation checks.

use std::collections::BTreeMap;

use super::*;

pub(in crate::vault) fn preflight_nonce(directory: &Path, nonce: &[u8; 32]) -> Result<(), VaultError> {
    let _lock = Lock::open_briefly(directory, LOCK_NAME).map_err(|_| VaultError::AgentAudit)?;
    let state = scan(directory)?;
    if state.sequence == 0 {
        return Err(VaultError::AgentAudit);
    }
    if state.used_nonces.contains(nonce) {
        return Err(VaultError::AgentNonceReplay);
    }
    Ok(())
}

/// A first purpose key may create the first audit record; still check any
/// existing chain for a spent nonce before generating a new key.
pub(in crate::vault) fn preflight_creation_nonce(directory: &Path, nonce: &[u8; 32]) -> Result<(), VaultError> {
    let _lock = Lock::open_briefly(directory, LOCK_NAME).map_err(|_| VaultError::AgentAudit)?;
    if scan(directory)?.used_nonces.contains(nonce) {
        return Err(VaultError::AgentNonceReplay);
    }
    Ok(())
}

pub(in crate::vault) fn create_reserved(
    directory: &Path,
    requester: NodeId,
    purpose: &str,
    policy: &[u8],
    public_key: &[u8; 32],
    require_existing: bool,
    nonce: Option<([u8; 32], u64)>,
) -> Result<(), VaultError> {
    let digest: [u8; 32] = Sha256::digest(policy).into();
    append(
        directory,
        Event {
            requester,
            action: Action::CreateReserved,
            purpose,
            context: None,
            digest: &digest,
            public_key: Some(public_key),
        },
        require_existing,
        nonce,
    )
}

/// Make a previously reserved remote creation usable only after the vault
/// document is durable and the member/session authorization still holds.
pub(in crate::vault) fn create_activated(
    directory: &Path,
    requester: NodeId,
    purpose: &str,
    policy: &[u8],
    public_key: &[u8; 32],
) -> Result<(), VaultError> {
    let digest: [u8; 32] = Sha256::digest(policy).into();
    append(
        directory,
        Event {
            requester,
            action: Action::CreateActivated,
            purpose,
            context: None,
            digest: &digest,
            public_key: Some(public_key),
        },
        true,
        None,
    )
}

/// Reserves a shorter member list, before the vault holds it.
pub(in crate::vault) fn limit_reserved(
    directory: &Path,
    requester: NodeId,
    purpose: &str,
    policy: &[u8],
    public_key: &[u8; 32],
) -> Result<(), VaultError> {
    limit(directory, Action::LimitReserved, requester, purpose, policy, public_key)
}

/// Puts a reserved list in force once the vault holds it durably, and retires
/// the key's earlier policies for good.
pub(in crate::vault) fn limit_activated(
    directory: &Path,
    requester: NodeId,
    purpose: &str,
    policy: &[u8],
    public_key: &[u8; 32],
) -> Result<(), VaultError> {
    limit(
        directory,
        Action::LimitActivated,
        requester,
        purpose,
        policy,
        public_key,
    )
}

fn limit(
    directory: &Path,
    action: Action,
    requester: NodeId,
    purpose: &str,
    policy: &[u8],
    public_key: &[u8; 32],
) -> Result<(), VaultError> {
    append(
        directory,
        Event {
            requester,
            action,
            purpose,
            context: None,
            digest: &Sha256::digest(policy).into(),
            public_key: Some(public_key),
        },
        true,
        None,
    )
}

/// How the audit names one encoded policy.
pub(in crate::vault) fn policy_digest(policy: &[u8]) -> String {
    hex::encode(Sha256::digest(policy))
}

/// Every policy this key ever had, by [`policy_digest`].
pub(in crate::vault) fn key_states(
    directory: &Path,
    purpose: &str,
    public_key: &[u8; 32],
) -> Result<BTreeMap<String, KeyState>, VaultError> {
    let _lock = Lock::open_briefly(directory, LOCK_NAME).map_err(|_| VaultError::AgentAudit)?;
    Ok(scan(directory)?
        .keys
        .of_key(&policy_ref(purpose, &[], public_key))
        .map(|(digest, state)| (digest.to_owned(), state))
        .collect())
}

fn policy_ref(purpose: &str, policy: &[u8], public_key: &[u8; 32]) -> KeyRef {
    (
        purpose.to_owned(),
        hex::encode(Sha256::digest(public_key)),
        policy_digest(policy),
    )
}

/// Refuses signing under a policy that is not in force: a remote creation or a
/// member limit that did not finish, or a list that a shorter one replaced.
pub(in crate::vault) fn ensure_activated(
    directory: &Path,
    purpose: &str,
    policy: &[u8],
    public_key: &[u8; 32],
) -> Result<(), VaultError> {
    let _lock = Lock::open_briefly(directory, LOCK_NAME).map_err(|_| VaultError::AgentAudit)?;
    let state = scan(directory)?;
    if state.sequence == 0 {
        return Err(VaultError::AgentAudit);
    }
    match state.keys.get(&policy_ref(purpose, policy, public_key)) {
        Some(KeyState::Active) => Ok(()),
        Some(KeyState::Retired) => Err(VaultError::AgentPolicyReplaced),
        Some(KeyState::LimitPending) => Err(VaultError::MemberLimitUnfinished),
        Some(KeyState::CreationPending) | None => Err(VaultError::AgentPolicyDenied),
    }
}

pub(in crate::vault) fn signed(
    directory: &Path,
    requester: NodeId,
    purpose: &str,
    context: &str,
    digest: &[u8; 32],
    public_key: &[u8; 32],
) -> Result<(), VaultError> {
    append(
        directory,
        Event {
            requester,
            action: Action::Sign,
            purpose,
            context: Some(context),
            digest,
            public_key: Some(public_key),
        },
        true,
        None,
    )
}

/// Records an authenticated, policy-level refusal and spends its nonce.
/// Unknown purposes have no key fingerprint to attribute.
pub(in crate::vault) fn denied(
    directory: &Path,
    requester: NodeId,
    request: &crate::agent_sign_protocol::SignRequest,
    public_key: Option<&[u8; 32]>,
    require_existing: bool,
) -> Result<(), VaultError> {
    append(
        directory,
        Event {
            requester,
            action: Action::Denied,
            purpose: &request.purpose,
            context: Some(&request.context),
            digest: &request.digest,
            public_key,
        },
        require_existing,
        Some((request.nonce, request.expires_at)),
    )
}

pub(in crate::vault) fn revoke_reserved(
    directory: &Path,
    requester: NodeId,
    purpose: &str,
    policy: &[u8],
    public_key: &[u8; 32],
) -> Result<(), VaultError> {
    let digest: [u8; 32] = Sha256::digest(policy).into();
    append(
        directory,
        Event {
            requester,
            action: Action::RevokeReserved,
            purpose,
            context: None,
            digest: &digest,
            public_key: Some(public_key),
        },
        true,
        None,
    )
}

pub(in crate::vault) fn reserve_nonce(
    directory: &Path,
    requester: NodeId,
    request: &crate::agent_sign_protocol::SignRequest,
    public_key: &[u8; 32],
) -> Result<(), VaultError> {
    append(
        directory,
        Event {
            requester,
            action: Action::NonceReserved,
            purpose: &request.purpose,
            context: Some(&request.context),
            digest: &request.digest,
            public_key: Some(public_key),
        },
        true,
        Some((request.nonce, request.expires_at)),
    )
}
