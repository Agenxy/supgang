//! The three fixed public areas Supgang asks a TPM for, and their strict parse.
//!
//! The parent is the TCG storage root key template for ECC P-256 (TCG TPM v2.0
//! Provisioning Guidance), unique field all zero. A TPM derives a primary key
//! from its owner seed and this template alone, so the same bytes recreate the
//! same parent after every restart, and never after the TPM is cleared.

use p256::{PublicKey, elliptic_curve::sec1::ToSec1Point};
use sha2::{Digest, Sha256};

use super::wire::{Malformed, Reader, put_sized};

pub const ALG_AES: u16 = 0x0006;
pub const ALG_XOR: u16 = 0x000A;
pub const ALG_HMAC: u16 = 0x0005;
pub const ALG_SHA256: u16 = 0x000B;
pub const ALG_NULL: u16 = 0x0010;
pub const ALG_ECDSA: u16 = 0x0018;
pub const ALG_ECDH: u16 = 0x0019;
pub const ALG_ECC: u16 = 0x0023;
pub const ALG_CFB: u16 = 0x0043;
pub const CURVE_P256: u16 = 0x0003;

/// fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth and noDA: made
/// inside the TPM, impossible to duplicate out of it, and outside its shared
/// dictionary-attack lockout (the empty authorization has nothing to guess).
const NON_EXPORTABLE: u32 = 1 << 1 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 10;
const RESTRICTED: u32 = 1 << 16;
const DECRYPT: u32 = 1 << 17;
const SIGN: u32 = 1 << 18;

/// Largest marshalled public area accepted: far above the 90 bytes of any here.
pub const MAX_PUBLIC_BYTES: usize = 128;

/// What a key is for. A key has exactly one use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// The storage primary that wraps the other two; never stored.
    Parent,
    /// Unrestricted P-256 ECDSA with SHA-256.
    Signing,
    /// Unrestricted P-256 key agreement.
    Agreement,
}

impl Role {
    /// Every byte of the public area before the key's own point.
    fn prefix(self) -> Vec<u8> {
        let (uses, symmetric, scheme): (u32, &[u16], &[u16]) = match self {
            Self::Parent => (RESTRICTED | DECRYPT, &[ALG_AES, 128, ALG_CFB], &[ALG_NULL]),
            Self::Signing => (SIGN, &[ALG_NULL], &[ALG_ECDSA, ALG_SHA256]),
            Self::Agreement => (DECRYPT, &[ALG_NULL], &[ALG_NULL]),
        };
        let mut out = Vec::with_capacity(MAX_PUBLIC_BYTES);
        let mut words = |values: &[u16]| {
            for value in values {
                out.extend_from_slice(&value.to_be_bytes());
            }
        };
        words(&[ALG_ECC, ALG_SHA256]);
        let attributes = NON_EXPORTABLE | uses;
        words(&[
            u16::try_from(attributes >> 16).unwrap_or(0),
            u16::try_from(attributes & 0xffff).unwrap_or(0),
        ]);
        // No authorization policy.
        words(&[0]);
        words(symmetric);
        words(scheme);
        words(&[CURVE_P256, ALG_NULL]);
        out
    }

    /// The complete input template, with an all-zero unique field.
    pub fn template(self) -> Result<Vec<u8>, Malformed> {
        let mut out = self.prefix();
        put_sized(&mut out, &[0_u8; 32])?;
        put_sized(&mut out, &[0_u8; 32])?;
        Ok(out)
    }
}

/// A public area that matches its role's template exactly and holds a point on
/// the curve. The TPM's own bytes are kept, because a key's name hashes them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicArea {
    pub bytes: Vec<u8>,
    pub key: PublicKey,
}

impl PublicArea {
    /// Accepts only this role's algorithms and attributes, so a key the TPM
    /// would let anyone export or use otherwise never passes.
    pub fn parse(bytes: &[u8], role: Role) -> Result<Self, Malformed> {
        let rest = bytes.strip_prefix(role.prefix().as_slice()).ok_or(Malformed)?;
        let mut reader = Reader::new(rest);
        let (x, y) = (reader.integer()?, reader.integer()?);
        reader.end()?;
        Ok(Self {
            bytes: bytes.to_vec(),
            key: point(&x, &y)?,
        })
    }

    /// The object name: its hash algorithm, then the hash of the area.
    pub fn name(&self) -> Vec<u8> {
        let mut out = ALG_SHA256.to_be_bytes().to_vec();
        out.extend_from_slice(&Sha256::digest(&self.bytes));
        out
    }

    pub fn compressed(&self) -> Result<[u8; 33], Malformed> {
        self.key
            .to_sec1_point(true)
            .as_bytes()
            .try_into()
            .map_err(|_| Malformed)
    }
}

/// A point from its coordinates, checked to be on the curve.
pub fn point(x: &[u8; 32], y: &[u8; 32]) -> Result<PublicKey, Malformed> {
    let mut sec1 = [4_u8; 65];
    sec1[1..33].copy_from_slice(x);
    sec1[33..].copy_from_slice(y);
    PublicKey::from_sec1_bytes(&sec1).map_err(|_| Malformed)
}

/// The two coordinates of a point.
pub fn coordinates(key: &PublicKey) -> Result<([u8; 32], [u8; 32]), Malformed> {
    let sec1 = key.to_sec1_point(false);
    let (x, y) = sec1
        .as_bytes()
        .get(1..)
        .and_then(|both| both.split_at_checked(32))
        .ok_or(Malformed)?;
    Ok((
        x.try_into().map_err(|_| Malformed)?,
        y.try_into().map_err(|_| Malformed)?,
    ))
}
