//! Bounded age v1 X25519 recipient encryption for the unattended NC0 share ceremony.
//!
//! Writes standard age v1 files with exactly one `X25519` stanza and one final
//! payload chunk, so a custodian decrypts them with the stock `age -d -i`.
//! Supgang holds only recipients (public keys); it never sees an identity
//! outside tests.

use chacha20poly1305::aead::Aead;
use curve25519_dalek::montgomery::MontgomeryPoint;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::age_scrypt::{MAX_PLAINTEXT, b64, cipher, hkdf, mac, random};

mod bech32;
#[cfg(test)]
mod tests;

const RECIPIENT_HRP: &str = "age";
const STANZA_INFO: &[u8] = b"age-encryption.org/v1/X25519";
const HEADER_PREFIX: &[u8] = b"age-encryption.org/v1\n-> X25519 ";
/// Longest accepted recipient text. A canonical X25519 recipient is 62 characters.
pub const MAX_RECIPIENT_CHARS: usize = 90;

/// A validated age v1 X25519 recipient (`age1...`), public material only.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Recipient {
    key: [u8; 32],
    text: String,
}

impl Recipient {
    /// Parse a canonical lowercase `age1...` X25519 recipient.
    ///
    /// # Errors
    /// Refuses anything longer than [`MAX_RECIPIENT_CHARS`], mixed or upper case,
    /// another human-readable part (such as a plugin recipient), a bad checksum,
    /// a payload other than 32 bytes, a noncanonical encoding, and a low-order point.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        if text.len() > MAX_RECIPIENT_CHARS {
            return Err("age recipient is too long");
        }
        if text.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err("age recipient must be lowercase");
        }
        let (hrp, data) = bech32::decode(text)?;
        if hrp != RECIPIENT_HRP {
            return Err("not an age X25519 recipient (expected age1...)");
        }
        let key: [u8; 32] = data
            .as_slice()
            .try_into()
            .map_err(|_| "age X25519 recipient must carry exactly 32 bytes")?;
        if bech32::encode(RECIPIENT_HRP, &key)? != text {
            return Err("age recipient encoding is not canonical");
        }
        // A clamped scalar is a multiple of the cofactor, so a low-order point maps
        // to the all-zero u-coordinate; age refuses such a shared secret.
        if MontgomeryPoint(key).mul_clamped([0x5a; 32]).to_bytes() == [0_u8; 32] {
            return Err("age X25519 recipient is a low-order point");
        }
        Ok(Self {
            key,
            text: text.to_owned(),
        })
    }

    /// The canonical `age1...` text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The raw 32-byte X25519 public key.
    #[must_use]
    pub const fn key(&self) -> &[u8; 32] {
        &self.key
    }
}

fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut key = Zeroizing::new([0_u8; 32]);
    hkdf::Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, key.as_mut())
        .map_err(|_| "age X25519 key derivation failed")?;
    Ok(key)
}

fn stanza_wrap_key(
    shared: &[u8; 32],
    ephemeral: &[u8; 32],
    recipient: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    let mut salt = [0_u8; 64];
    let (left, right) = salt.split_at_mut(32);
    left.copy_from_slice(ephemeral);
    right.copy_from_slice(recipient);
    hkdf32(shared, &salt, STANZA_INFO)
}

/// Encrypt `plaintext` to one X25519 recipient as a standard age v1 file.
///
/// # Errors
/// Refuses an empty or oversized plaintext, randomness failure, and an all-zero shared secret.
pub fn encrypt(plaintext: &[u8], recipient: &Recipient) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if plaintext.is_empty() || plaintext.len() > MAX_PLAINTEXT {
        return Err("share exceeds age payload limit");
    }
    let file_key = random::<16>()?;
    let nonce = random::<16>()?;
    let ephemeral_secret = random::<32>()?;
    let ephemeral = MontgomeryPoint::mul_base_clamped(*ephemeral_secret).to_bytes();
    let mut shared = MontgomeryPoint(recipient.key).mul_clamped(*ephemeral_secret);
    drop(ephemeral_secret);
    if shared.to_bytes() == [0_u8; 32] {
        shared.zeroize();
        return Err("age X25519 shared secret is zero");
    }
    let wrap_key = stanza_wrap_key(&shared.to_bytes(), &ephemeral, &recipient.key);
    shared.zeroize();
    let wrap_key = wrap_key?;
    let wrapped = cipher(&wrap_key)?
        .encrypt(&[0_u8; 12].into(), &file_key[..])
        .map_err(|_| "could not wrap age file key")?;
    let mut header = Vec::with_capacity(160);
    header.extend_from_slice(HEADER_PREFIX);
    header.extend_from_slice(b64(&ephemeral).as_bytes());
    header.push(b'\n');
    header.extend_from_slice(b64(&wrapped).as_bytes());
    header.extend_from_slice(b"\n---");
    let tag = mac(&file_key, &header)?;
    header.push(b' ');
    header.extend_from_slice(b64(&tag).as_bytes());
    header.push(b'\n');
    let payload_key = hkdf(&file_key, &nonce[..], b"payload")?;
    let mut chunk_nonce = [0_u8; 12];
    chunk_nonce[11] = 1;
    let ciphertext = cipher(&payload_key)?
        .encrypt(&chunk_nonce.into(), plaintext)
        .map_err(|_| "could not encrypt age payload")?;
    let mut output = Zeroizing::new(Vec::with_capacity(header.len() + 16 + ciphertext.len()));
    output.extend_from_slice(&header);
    output.extend_from_slice(nonce.as_ref());
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// Test-only age X25519 identity (`AGE-SECRET-KEY-1...`).
#[cfg(test)]
pub struct Identity {
    secret: Zeroizing<[u8; 32]>,
}

#[cfg(test)]
impl Identity {
    /// Generate a throwaway identity from the OS CSPRNG.
    pub fn generate() -> Result<Self, &'static str> {
        Ok(Self {
            secret: random::<32>()?,
        })
    }

    /// Parse the standard uppercase `AGE-SECRET-KEY-1...` encoding.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        let (hrp, mut data) = bech32::decode(text)?;
        if hrp != "age-secret-key-" {
            return Err("not an age X25519 identity");
        }
        let secret: Result<[u8; 32], _> = data.as_slice().try_into();
        data.zeroize();
        Ok(Self {
            secret: Zeroizing::new(secret.map_err(|_| "age identity must carry 32 bytes")?),
        })
    }

    /// The matching recipient.
    pub fn recipient(&self) -> Result<Recipient, &'static str> {
        let key = MontgomeryPoint::mul_base_clamped(*self.secret).to_bytes();
        Recipient::parse(&bech32::encode(RECIPIENT_HRP, &key)?)
    }

    /// Unwrap one X25519 stanza body to the 16-byte file key.
    pub fn unwrap_stanza(&self, ephemeral_b64: &[u8], body_b64: &[u8]) -> Result<Zeroizing<[u8; 16]>, &'static str> {
        use crate::age_scrypt::decode_exact;
        let ephemeral = decode_exact::<32>(ephemeral_b64)?;
        let body = decode_exact::<32>(body_b64)?;
        let own = MontgomeryPoint::mul_base_clamped(*self.secret).to_bytes();
        let mut shared = MontgomeryPoint(ephemeral).mul_clamped(*self.secret);
        if shared.to_bytes() == [0_u8; 32] {
            return Err("age X25519 shared secret is zero");
        }
        let wrap_key = stanza_wrap_key(&shared.to_bytes(), &ephemeral, &own)?;
        shared.zeroize();
        let file_key = Zeroizing::new(
            cipher(&wrap_key)?
                .decrypt(&[0_u8; 12].into(), &body[..])
                .map_err(|_| "age identity does not match this file")?,
        );
        Ok(Zeroizing::new(
            file_key.as_slice().try_into().map_err(|_| "invalid age file key")?,
        ))
    }

    /// Decrypt a single-stanza age v1 X25519 file written by [`encrypt`].
    pub fn decrypt(&self, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        use crate::age_scrypt::{decode_exact, verify_mac};
        let body = input
            .strip_prefix(HEADER_PREFIX)
            .ok_or("not a single-stanza age X25519 file")?;
        let ephemeral_b64 = body.get(..43).ok_or("truncated age stanza")?;
        let body = body
            .get(43..)
            .and_then(|rest| rest.strip_prefix(b"\n"))
            .ok_or("truncated age stanza")?;
        let wrapped_b64 = body.get(..43).ok_or("truncated age stanza")?;
        let rest = body
            .get(43..)
            .and_then(|rest| rest.strip_prefix(b"\n--- "))
            .ok_or("invalid age header terminator")?;
        let mac_b64 = rest.get(..43).ok_or("truncated age MAC")?;
        let payload = rest
            .get(43..)
            .and_then(|rest| rest.strip_prefix(b"\n"))
            .ok_or("truncated age MAC")?;
        let header_len = input.len() - payload.len() - 1 - 43 - 1;
        let file_key = self.unwrap_stanza(ephemeral_b64, wrapped_b64)?;
        let expected = decode_exact::<32>(mac_b64)?;
        verify_mac(
            &file_key,
            input.get(..header_len).ok_or("truncated age header")?,
            &expected,
        )?;
        let nonce = payload.get(..16).ok_or("truncated age nonce")?;
        let payload_key = hkdf(&file_key, nonce, b"payload")?;
        let mut chunk_nonce = [0_u8; 12];
        chunk_nonce[11] = 1;
        let plaintext = cipher(&payload_key)?
            .decrypt(&chunk_nonce.into(), payload.get(16..).ok_or("truncated age payload")?)
            .map_err(|_| "age payload authentication failed")?;
        Ok(Zeroizing::new(plaintext))
    }
}
