//! The owner's switch for signing and key creation asked for by other members.

use std::path::Path;

use sha2::{Digest as _, Sha256};

use super::{Kind, VaultError, agent_audit, load, unix_now};
use crate::{
    agent_keygen_protocol::KeygenRequest, agent_sign_protocol::SignRequest, ids::NodeId, settings::Settings, state,
    storage::validate_directory,
};

/// Audit contexts of refused key creation, which has no signing context.
const SIGNING_KEY_CONTEXT: &str = "keygen.signing";
const SSH_KEY_CONTEXT: &str = "keygen.ssh";

/// What another member asked this computer's vault to do.
#[derive(Clone, Copy)]
pub(super) enum RemoteRequest<'a> {
    Sign(&'a SignRequest),
    Keygen(&'a KeygenRequest),
}

impl RemoteRequest<'_> {
    fn validate(self) -> Result<(), VaultError> {
        match self {
            Self::Sign(request) => request.validate(unix_now()),
            Self::Keygen(request) => request.validate(unix_now()),
        }
        .map_err(|_| VaultError::InvalidSigningRequest)
    }

    /// The request as the audit records a refusal. For key creation the digest
    /// is that of the policy asked for.
    fn audited(self) -> Result<SignRequest, VaultError> {
        Ok(match self {
            Self::Sign(request) => request.clone(),
            Self::Keygen(request) => SignRequest {
                nonce: request.nonce,
                purpose: request.purpose.clone(),
                context: if request.ssh {
                    SSH_KEY_CONTEXT
                } else {
                    SIGNING_KEY_CONTEXT
                }
                .to_owned(),
                digest: Sha256::digest(request.policy.encode()?).into(),
                expires_at: request.expires_at,
            },
        })
    }
}

/// Refuses a member's request while the owner's switch is off, before the
/// vault is opened. The settings file is read each time, so a change applies
/// to the next request, and one that cannot be read refuses.
///
/// The caller holds the live session that authenticated `requester`. Works on
/// any member and without a vault, because key creation needs neither the hive
/// root nor an existing vault.
pub(super) fn admit(
    state_directory: &Path,
    requester: NodeId,
    request: RemoteRequest<'_>,
    session_current: &impl Fn() -> bool,
) -> Result<(), VaultError> {
    if crate::settings::load(state_directory).is_ok_and(Settings::remote_signing) {
        return Ok(());
    }
    // The refusal stands whether or not it can be recorded.
    let _recorded = record(state_directory, requester, request, session_current);
    Err(VaultError::RemoteSigningOff)
}

fn record(
    state_directory: &Path,
    requester: NodeId,
    request: RemoteRequest<'_>,
    session_current: &impl Fn() -> bool,
) -> Result<(), VaultError> {
    request.validate()?;
    let revoked = state::open_read_only(state_directory)
        .map_err(|_| VaultError::MemberAuthority)?
        .revocations()
        .contains(&requester);
    if revoked || !session_current() {
        return Err(VaultError::MemberAuthority);
    }
    let directory = validate_directory(state_directory)?;
    let audited = request.audited()?;
    let entries = load(&directory)?.map_or_else(Vec::new, |document| document.entries);
    let public_key = match request {
        RemoteRequest::Sign(request) => entries
            .iter()
            .find(|entry| entry.name == request.purpose && entry.kind == Kind::SigningEd25519)
            .and_then(|entry| entry.signing_public),
        RemoteRequest::Keygen(_) => None,
    };
    // A vault that holds an agent key must already have an audit. Any other
    // computer may start one with this refusal.
    let audit_must_exist = entries.iter().any(|entry| entry.policy.is_some());
    agent_audit::denied(&directory, requester, &audited, public_key.as_ref(), audit_must_exist)
}

#[cfg(test)]
mod tests;
