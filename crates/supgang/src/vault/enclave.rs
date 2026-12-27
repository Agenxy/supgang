//! Platform custody for the vault agreement keys.

use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
use super::compressed_point;
use super::{PUBLIC_BYTES, VaultError};
use crate::device_key::custody::{CustodyKind, SealedKey};

/// The key-agreement key a vault is sealed to.
pub trait Enclave {
    /// Creates a new key, returning its restore record and compressed public key.
    ///
    /// # Errors
    /// Refuses when the platform key cannot be created.
    fn generate(&self) -> Result<(SealedKey, [u8; PUBLIC_BYTES]), VaultError>;
    /// Creates a new key whose private agreement requires owner presence.
    ///
    /// # Errors
    /// Refuses when the platform cannot create a presence-gated key.
    fn generate_presence(&self) -> Result<(SealedKey, [u8; PUBLIC_BYTES]), VaultError>;
    /// The raw P-256 shared secret between the sealed key and `peer`.
    ///
    /// # Errors
    /// Refuses a record of another kind and any platform failure.
    fn agree(&self, sealed: &SealedKey, peer: &[u8; PUBLIC_BYTES]) -> Result<Zeroizing<[u8; 32]>, VaultError>;
    /// Completes the agreement only after the platform approves owner presence.
    ///
    /// # Errors
    /// Refuses when presence is declined or unavailable.
    fn agree_presence(
        &self,
        sealed: &SealedKey,
        peer: &[u8; PUBLIC_BYTES],
        reason: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError>;
    /// Whether this platform can confirm owner presence at all, asked before
    /// any long or durable step of an operation that needs it.
    ///
    /// # Errors
    /// [`VaultError::PresenceUnavailable`] where there is no such thing.
    fn presence(&self) -> Result<(), VaultError> {
        Ok(())
    }
    /// Checks that an existing vault key still works before more is sealed to
    /// it. Only a key that its owner can destroy by clearing the hardware needs
    /// this.
    ///
    /// # Errors
    /// Refuses when the platform can no longer use the key.
    fn usable(&self, _sealed: &SealedKey) -> Result<(), VaultError> {
        Ok(())
    }
}

/// This computer's own vault hardware: a Mac's Secure Enclave through the
/// sibling helper, or a Linux computer's TPM 2.0. Neither falls back to a file.
#[derive(Clone, Copy, Debug)]
pub struct PlatformVaultKey;

impl PlatformVaultKey {
    /// The only custody a vault made on this platform can have.
    pub(crate) const KIND: Option<CustodyKind> = if cfg!(target_os = "macos") {
        Some(CustodyKind::SecureEnclave)
    } else if cfg!(target_os = "linux") {
        Some(CustodyKind::Tpm2)
    } else {
        None
    };
    /// The custody name in the JSON vault listing.
    pub(crate) const LABEL: &str = if cfg!(target_os = "macos") {
        "secure-enclave"
    } else {
        "tpm2"
    };
    /// What this computer's vault hardware is called in messages.
    pub(crate) const HARDWARE: &str = if cfg!(target_os = "macos") {
        "this Mac's Secure Enclave"
    } else {
        "this computer's TPM 2.0"
    };
    /// What this computer is called in messages.
    pub(crate) const COMPUTER: &str = if cfg!(target_os = "macos") {
        "this Mac"
    } else {
        "this computer"
    };
}

/// Refuses a vault sealed by the other platform's hardware, which could still
/// be listed and added to here but never read.
pub(super) fn require_platform(kind: CustodyKind, platform: Option<CustodyKind>) -> Result<(), VaultError> {
    match kind {
        CustodyKind::SecureEnclave if platform != Some(kind) => Err(VaultError::SealedElsewhere {
            hardware: "a Mac's Secure Enclave",
        }),
        CustodyKind::Tpm2 if platform != Some(kind) => Err(VaultError::SealedElsewhere {
            hardware: "a Linux computer's TPM",
        }),
        _ => Ok(()),
    }
}

#[cfg(target_os = "macos")]
impl Enclave for PlatformVaultKey {
    fn generate(&self) -> Result<(SealedKey, [u8; PUBLIC_BYTES]), VaultError> {
        let (sealed, public) = crate::device_key::secure_enclave::generate_agreement()?;
        Ok((sealed, compressed_point(&public)?))
    }
    fn generate_presence(&self) -> Result<(SealedKey, [u8; PUBLIC_BYTES]), VaultError> {
        let (sealed, public) = crate::device_key::secure_enclave::generate_presence_agreement()?;
        Ok((sealed, compressed_point(&public)?))
    }
    fn agree(&self, sealed: &SealedKey, peer: &[u8; PUBLIC_BYTES]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Ok(crate::device_key::secure_enclave::agree(sealed, peer)?)
    }
    fn agree_presence(
        &self,
        sealed: &SealedKey,
        peer: &[u8; PUBLIC_BYTES],
        reason: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Ok(crate::device_key::secure_enclave::agree_presence(sealed, peer, reason)?)
    }
}

/// A vault key in a TPM 2.0. It is used without a prompt, and every operation
/// that needs the owner's presence is refused: a TPM cannot tell.
#[cfg(any(target_os = "linux", test))]
impl Enclave for crate::device_key::tpm2::Engine {
    fn generate(&self) -> Result<(SealedKey, [u8; PUBLIC_BYTES]), VaultError> {
        Ok(self.generate_agreement()?)
    }
    fn generate_presence(&self) -> Result<(SealedKey, [u8; PUBLIC_BYTES]), VaultError> {
        Err(VaultError::PresenceUnavailable)
    }
    fn agree(&self, sealed: &SealedKey, peer: &[u8; PUBLIC_BYTES]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Ok(Self::agree(self, sealed, peer)?)
    }
    fn agree_presence(
        &self,
        _sealed: &SealedKey,
        _peer: &[u8; PUBLIC_BYTES],
        _reason: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Err(VaultError::PresenceUnavailable)
    }
    fn presence(&self) -> Result<(), VaultError> {
        Err(VaultError::PresenceUnavailable)
    }
    fn usable(&self, sealed: &SealedKey) -> Result<(), VaultError> {
        Ok(self.check_agreement(sealed)?)
    }
}

#[cfg(target_os = "linux")]
impl Enclave for PlatformVaultKey {
    fn generate(&self) -> Result<(SealedKey, [u8; PUBLIC_BYTES]), VaultError> {
        Enclave::generate(&tpm())
    }
    fn generate_presence(&self) -> Result<(SealedKey, [u8; PUBLIC_BYTES]), VaultError> {
        tpm().generate_presence()
    }
    fn agree(&self, sealed: &SealedKey, peer: &[u8; PUBLIC_BYTES]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Enclave::agree(&tpm(), sealed, peer)
    }
    fn agree_presence(
        &self,
        sealed: &SealedKey,
        peer: &[u8; PUBLIC_BYTES],
        reason: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        tpm().agree_presence(sealed, peer, reason)
    }
    fn presence(&self) -> Result<(), VaultError> {
        tpm().presence()
    }
    fn usable(&self, sealed: &SealedKey) -> Result<(), VaultError> {
        tpm().usable(sealed)
    }
}

#[cfg(target_os = "linux")]
fn tpm() -> crate::device_key::tpm2::Engine {
    crate::device_key::tpm2::Engine::device()
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
impl Enclave for PlatformVaultKey {
    fn generate(&self) -> Result<(SealedKey, [u8; PUBLIC_BYTES]), VaultError> {
        Err(wrong_platform())
    }
    fn generate_presence(&self) -> Result<(SealedKey, [u8; PUBLIC_BYTES]), VaultError> {
        Err(wrong_platform())
    }
    fn agree(&self, _sealed: &SealedKey, _peer: &[u8; PUBLIC_BYTES]) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Err(wrong_platform())
    }
    fn agree_presence(
        &self,
        _sealed: &SealedKey,
        _peer: &[u8; PUBLIC_BYTES],
        _reason: &str,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        Err(wrong_platform())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn wrong_platform() -> VaultError {
    crate::device_key::custody::CustodyError::Unavailable(crate::device_key::custody::UnavailableReason::WrongPlatform)
        .into()
}
