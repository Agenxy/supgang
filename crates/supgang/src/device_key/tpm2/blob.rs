//! What `SealedKey::bytes` holds for a TPM key.
//!
//! Canonical CBOR `[1, role, parent, public, private]`: the format version, the
//! key's one use (1 signing, 2 agreement), the parent's public area, the key's
//! public area, and the private part wrapped by the parent inside the TPM. The
//! parent's area pins which primary key must come back from the fixed template;
//! it is what tells a cleared or different TPM apart from a damaged record.

use minicbor::{Decoder, Encoder};

use super::{
    super::custody::{CustodyError, CustodyKind, SealedKey},
    template::{MAX_PUBLIC_BYTES, PublicArea, Role},
};

const VERSION: u8 = 1;
/// Largest wrapped private part accepted; a P-256 key needs about 126 bytes.
pub const MAX_PRIVATE_BYTES: usize = 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Blob {
    pub role: Role,
    pub parent: PublicArea,
    pub public: PublicArea,
    pub private: Vec<u8>,
}

impl Blob {
    pub fn seal(&self) -> Result<SealedKey, CustodyError> {
        let role = match self.role {
            Role::Signing => 1,
            Role::Agreement => 2,
            Role::Parent => return Err(CustodyError::InvalidSealedKey),
        };
        let mut e = Encoder::new(Vec::new());
        e.array(5)
            .and_then(|e| e.u8(VERSION))
            .and_then(|e| e.u8(role))
            .and_then(|e| e.bytes(&self.parent.bytes))
            .and_then(|e| e.bytes(&self.public.bytes))
            .and_then(|e| e.bytes(&self.private))
            .map_err(|_| CustodyError::InvalidSealedKey)?;
        Ok(SealedKey {
            kind: CustodyKind::Tpm2,
            bytes: e.into_writer(),
        })
    }

    /// Opens a record made for `role` and nothing else.
    pub fn open(sealed: &SealedKey, role: Role) -> Result<Self, CustodyError> {
        sealed.require_kind(CustodyKind::Tpm2)?;
        let blob = Self::decode(&sealed.bytes).ok_or(CustodyError::InvalidSealedKey)?;
        // Re-encoding refuses every other spelling of the same record.
        if blob.role != role || blob.seal()? != *sealed {
            return Err(CustodyError::InvalidSealedKey);
        }
        Ok(blob)
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut d = Decoder::new(bytes);
        if d.array().ok()? != Some(5) || d.u8().ok()? != VERSION {
            return None;
        }
        let role = match d.u8().ok()? {
            1 => Role::Signing,
            2 => Role::Agreement,
            _ => return None,
        };
        let mut area = |role| {
            let bytes = d.bytes().ok().filter(|bytes| bytes.len() <= MAX_PUBLIC_BYTES)?;
            PublicArea::parse(bytes, role).ok()
        };
        let (parent, public) = (area(Role::Parent)?, area(role)?);
        let private = d
            .bytes()
            .ok()
            .filter(|bytes| !bytes.is_empty() && bytes.len() <= MAX_PRIVATE_BYTES)?;
        Some(Self {
            role,
            parent,
            public,
            private: private.to_vec(),
        })
    }
}
