//! Public vault refusal types with no secret-bearing messages.

use super::PlatformVaultKey;
use crate::{artifact, device_key::custody::CustodyError, ids::NodeId, storage};
use std::io;
use thiserror::Error;

/// A vault refusal. Messages never include secret bytes.
#[derive(Debug, Error)]
pub enum VaultError {
    /// The name is empty, too long or uses other characters.
    #[error("secret names are 1 to 64 lowercase letters, digits, '.', '_' or '-', starting with a letter or digit")]
    InvalidName,
    /// The note is too long or contains control characters.
    #[error("notes are at most 200 bytes of printable text")]
    InvalidNote,
    /// The secret is empty or larger than the vault accepts.
    #[error("a secret must be 1 to 8192 bytes")]
    InvalidSecret,
    /// The signing request is malformed.
    #[error("signing context must be 1 to 64 ASCII bytes from [a-z0-9._-], and --sha256 must be 64 hex characters")]
    InvalidSigningRequest,
    /// An agent signing policy is malformed or noncanonical.
    #[error("agent signing policy must have sorted, unique, bounded contexts and member identities")]
    InvalidAgentPolicy,
    /// The key's immutable agent policy does not admit this request.
    #[error("the signing key's agent policy refuses this member or context")]
    AgentPolicyDenied,
    /// A supplied public fingerprint does not identify the selected signing key.
    #[error("the signing key does not match the expected public fingerprint")]
    AgentFingerprintMismatch,
    /// An already scoped key cannot be given a different immutable policy.
    #[error("the signing key already has a different immutable agent policy; rotate to a new key")]
    AgentPolicyAlreadySet,
    /// The audit records that a shorter member list replaced this one.
    #[error(
        "this vault file is older than a permanent change to the key's member list, so the key is refused; restore the current vault file, or run supgang vault limit-members again with the exact list it was limited to"
    )]
    AgentPolicyReplaced,
    /// A shorter member list was saved, but not activated.
    #[error(
        "a change to the key's member list did not finish, so the key is refused; run the same supgang vault limit-members command again, for which the audit keeps room"
    )]
    MemberLimitUnfinished,
    /// The key has no policy whose list could be shortened.
    #[error("the signing key has no agent policy, so no member can use it; see supgang vault migrate-agent-policy")]
    MemberLimitNeedsPolicy,
    /// The new list names someone the key does not sign for now.
    #[error("the key does not sign for {0} now, and its member list can only get shorter; nothing changed")]
    MemberLimitWidens(NodeId),
    /// The new list names someone who is not a current member.
    #[error("{0} is not a current member of this hive; nothing changed")]
    MemberLimitUnknown(NodeId),
    /// The new list would stop this computer's own signing.
    #[error("the new member list leaves out this computer, which would stop its own signing; add its node ID")]
    MemberLimitExcludesSelf,
    /// The key or its audit changed after the owner confirmed.
    #[error("the key changed while you were confirming; nothing changed, so check it and run the command again")]
    MemberLimitChanged,
    /// Current certified membership could not be established.
    #[error("current local hive membership could not be verified for agent signing")]
    MemberAuthority,
    /// A non-authority computer cannot use its local vault for agent signing.
    #[error(
        "local agent signing requires the root-authority computer; use --remote to request a signature from that computer"
    )]
    RootAuthorityRequired,
    /// Agent audit is missing, changed, contended or could not be synced.
    #[error("agent audit cannot be verified or made durable; no signature was released")]
    AgentAudit,
    /// All bounded agent audit segments are full.
    #[error("agent audit is full; signing is paused until a reviewed audit checkpoint can be installed")]
    AgentAuditFull,
    /// The agent audit cannot take every record of a change.
    #[error(
        "the agent audit is full: it has no room for every record of this change and a signature after it, so nothing changed; it stays full until a reviewed audit checkpoint can be installed"
    )]
    AgentAuditNoRoom,
    /// Agent key creation reached an operational rolling-day limit.
    #[error("agent key creation reached its per-member or hive 24-hour limit")]
    AgentKeyCreationLimit,
    /// A member request nonce has already been spent.
    #[error("agent signing request nonce was already used")]
    AgentNonceReplay,
    /// The bounded live member request set is full.
    #[error("agent signing request nonce capacity is full")]
    AgentNonceLimit,
    /// The purpose reached its operational hourly signing budget.
    #[error("agent signing purpose reached its per-member or hive hourly limit")]
    AgentSignLimit,
    /// Authenticated denials reached their hourly audit budget.
    #[error("agent signing denial audit reached its per-member or hive hourly limit")]
    AgentDenialLimit,
    /// The owner turned off signing and key creation for other members.
    #[error("this computer's owner turned off signing and key creation for other members")]
    RemoteSigningOff,
    /// Signing keys are never exportable.
    #[error("signing keys cannot be exported with vault get or vault run; use supgang sign")]
    SigningKeyNotExportable,
    /// SSH keys are never exportable.
    #[error("SSH keys cannot be exported with vault get or vault run; use supgang ssh-agent")]
    SshKeyNotExportable,
    /// LMS key material is never exported.
    #[error("LMS keys cannot be exported with vault get or vault run")]
    LmsKeyNotExportable,
    /// A key reserved for LMS cannot be overwritten or removed.
    #[error("LMS roots cannot be replaced or removed; retire the root and retain its reservation record")]
    LmsRootRetained,
    /// The entry is not an LMS root.
    #[error("the named vault entry is not an LMS root")]
    NotLmsKey,
    /// Older LMS roots remain readable but cannot sign without a per-root
    /// presence-gated wrap created before the seed existed.
    #[error("the LMS root lacks a presence-bound seed wrap and cannot sign; create a new root")]
    LmsPresenceRequired,
    /// The NC0 package header, size, or contents are invalid.
    #[error("the NC0 format-2 package is invalid or changed while being read")]
    InvalidNc0Package,
    /// Local q records do not agree.
    #[error("LMS reservation records disagree; signing is refused")]
    LmsStateMismatch,
    /// The caller's independent release log does not support this q.
    #[error("LMS release-log evidence does not permit this q")]
    LmsReleaseLog,
    /// No LMS leaf remains.
    #[error("the LMS root has exhausted all 1048576 leaf numbers")]
    LmsExhausted,
    /// Forward-only recovery target is unsafe.
    #[error("LMS advance target must exceed both local records and the external release log")]
    LmsAdvanceRefused,
    /// Product-root role label is not recognized.
    #[error("NC0 root role must be 'primary' or 'recovery'")]
    InvalidLmsRole,
    /// Master secret length is not 32 bytes.
    #[error("NC0 master secret must be exactly 32 bytes")]
    InvalidLmsMasterLength,
    /// Key generation could not prove that its orphan journal was removed.
    #[error("LMS key generation could not verify or clean its orphan journal; inspect vault state before retrying")]
    LmsOrphanCleanup,
    /// The entry is not a signing key.
    #[error("the named vault entry is not an Ed25519 signing key")]
    NotSigningKey,
    /// The entry is not an SSH key.
    #[error("the named vault entry is not an ssh-ed25519 key")]
    NotSshKey,
    /// The SSH data is too large to sign.
    #[error("SSH agent signing data exceeds 256 KiB")]
    SshDataTooLarge,
    /// No secret has this name.
    #[error("no secret named {0} in this computer's vault")]
    NotFound(String),
    /// A secret already has this name and replacement was not requested.
    #[error("a vault entry named {0} already exists")]
    AlreadyExists(String),
    /// The vault holds its maximum number of secrets.
    #[error("the vault already holds 128 secrets; remove one first")]
    Full,
    /// Another vault change holds the lock.
    #[error("another vault change is in progress; retry the command")]
    Busy,
    /// The enclave key is unusable here, for the stated reason.
    #[error("the vault needs {hardware}: {0}", hardware = PlatformVaultKey::HARDWARE)]
    Enclave(#[from] CustodyError),
    /// The vault file came from a computer with other key hardware.
    #[error(
        "this vault is sealed to {hardware} and cannot be used on {computer}; store the secrets again in a new vault here",
        computer = PlatformVaultKey::COMPUTER
    )]
    SealedElsewhere {
        /// The hardware that made the vault key.
        hardware: &'static str,
    },
    /// No hardware here can confirm that the owner is present.
    #[error(
        "this needs the owner's presence, which Supgang can confirm only with Touch ID on a Mac; Linux has no equivalent yet, and a PIN does not count"
    )]
    PresenceUnavailable,
    /// The vault file is malformed, from another computer or tampered with.
    #[error("the vault file is invalid, belongs to another computer, or was altered")]
    Corrupt,
    /// The protected state directory failed validation.
    #[error(transparent)]
    Storage(#[from] storage::StorageError),
    /// A protected file failed validation.
    #[error(transparent)]
    Artifact(#[from] artifact::ArtifactError),
    /// The audit record could not be written, so the secret was not released.
    #[error("the vault could not record this read in vault-audit.log, so it released nothing")]
    Audit,
    /// The operating system rejected a vault-file operation.
    #[error("vault filesystem operation failed")]
    Io(#[from] io::Error),
}
