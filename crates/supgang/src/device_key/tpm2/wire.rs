//! Bounded big-endian TPM 2.0 marshalling. Nothing here allocates from a
//! length the TPM sent before that length has been checked against the input.

use super::super::custody::UnavailableReason;

/// Bytes that do not follow the expected structure exactly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Malformed;

impl From<Malformed> for UnavailableReason {
    fn from(_: Malformed) -> Self {
        Self::TpmProtocol
    }
}

/// A strict cursor over one response or stored structure.
pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub fn take(&mut self, count: usize) -> Result<&'a [u8], Malformed> {
        let (head, rest) = self.0.split_at_checked(count).ok_or(Malformed)?;
        self.0 = rest;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8, Malformed> {
        self.take(1)?.first().copied().ok_or(Malformed)
    }

    pub fn u16(&mut self) -> Result<u16, Malformed> {
        self.take(2)?.try_into().map(u16::from_be_bytes).map_err(|_| Malformed)
    }

    pub fn u32(&mut self) -> Result<u32, Malformed> {
        self.take(4)?.try_into().map(u32::from_be_bytes).map_err(|_| Malformed)
    }

    /// A `TPM2B`: a 16-bit length, at most `maximum`, and that many bytes.
    pub fn sized(&mut self, maximum: usize) -> Result<&'a [u8], Malformed> {
        let length = usize::from(self.u16()?);
        if length > maximum {
            return Err(Malformed);
        }
        self.take(length)
    }

    /// An unsigned integer of at most 32 bytes, left-padded: a TPM may drop
    /// leading zero bytes of a coordinate or a signature half.
    pub fn integer(&mut self) -> Result<[u8; 32], Malformed> {
        let bytes = self.sized(32)?;
        let mut padded = [0_u8; 32];
        padded
            .get_mut(32 - bytes.len()..)
            .ok_or(Malformed)?
            .copy_from_slice(bytes);
        Ok(padded)
    }

    /// Refuses trailing bytes.
    pub const fn end(&self) -> Result<(), Malformed> {
        if self.0.is_empty() { Ok(()) } else { Err(Malformed) }
    }
}

/// Appends a `TPM2B`.
pub fn put_sized(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Malformed> {
    out.extend_from_slice(&u16::try_from(bytes.len()).map_err(|_| Malformed)?.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}
