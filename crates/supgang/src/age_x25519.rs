//! Bounded age v1 X25519 recipient encryption for the unattended NC0 share ceremony.
//!
//! Writes standard age v1 files with exactly one `X25519` stanza and one final
//! payload chunk, so a custodian decrypts them with the stock `age -d -i`.
//! Supgang holds only recipients (public keys); it never sees an identity
//! outside tests.

use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use chacha20poly1305::aead::Aead;
use curve25519_dalek::montgomery::MontgomeryPoint;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::age_scrypt::{MAX_FILE, MAX_PLAINTEXT, b64, cipher, decode_exact, hkdf, mac, random, verify_mac};

mod bech32;
#[cfg(test)]
mod tests;

const RECIPIENT_HRP: &str = "age";
const STANZA_INFO: &[u8] = b"age-encryption.org/v1/X25519";
const HEADER_PREFIX: &[u8] = b"age-encryption.org/v1\n-> X25519 ";
/// Longest accepted recipient text. A canonical X25519 recipient is 62 characters.
pub const MAX_RECIPIENT_CHARS: usize = 90;
const PQ_RECIPIENT_PREFIX: &str = "age1pq1";
const PQ_IDENTITY_PREFIX: &str = "AGE-SECRET-KEY-PQ-1";
/// Refusal for an age 1.3+ post-quantum hybrid recipient.
pub const PQ_RECIPIENT_REFUSAL: &str =
    "post-quantum age1pq recipients are not supported; generate the identity with `age-keygen -pq=false`";
const PQ_IDENTITY_REFUSAL: &str =
    "post-quantum AGE-SECRET-KEY-PQ identities are not supported; generate the identity with `age-keygen -pq=false`";

fn starts_with_ignoring_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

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
        // age 1.3+ `age-keygen` defaults to ML-KEM hybrid keys (HRP `age1pq`). Match the
        // separator too: `1` is no Bech32 data character, so no X25519 key starts `age1pq1`.
        if starts_with_ignoring_case(text, PQ_RECIPIENT_PREFIX) {
            return Err(PQ_RECIPIENT_REFUSAL);
        }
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
        // The holder's identity derives its own public key in canonical form and age
        // binds the recipient bytes into the wrap key, so a share wrapped to any other
        // encoding of the same point could never be opened. Refuse it.
        if canonical_u(&key) != key {
            return Err("age X25519 recipient is not a canonical u-coordinate");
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
    #[cfg(test)]
    #[must_use]
    pub const fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The point's canonical u-coordinate, for comparing recipients.
    #[must_use]
    pub fn canonical_key(&self) -> [u8; 32] {
        canonical_u(&self.key)
    }
}

/// Bech32 `age1...` text for raw key bytes, canonical or not, for tests.
#[cfg(test)]
pub fn encode_recipient_for_test(key: &[u8; 32]) -> Result<String, &'static str> {
    bech32::encode(RECIPIENT_HRP, key)
}

/// Canonical little-endian u-coordinate: clear bit 255, then reduce modulo
/// `p = 2^255 - 19`. After masking, only `p..2^255` needs one subtraction.
#[must_use]
pub fn canonical_u(key: &[u8; 32]) -> [u8; 32] {
    let mut u = *key;
    if let Some(top) = u.last_mut() {
        *top &= 0x7f;
    }
    let at_least_p = u.first().is_some_and(|low| *low >= 0xed)
        && u.get(1..31)
            .is_some_and(|middle| middle.iter().all(|byte| *byte == 0xff))
        && u.last() == Some(&0x7f);
    if at_least_p {
        let low = u.first().map_or(0, |low| low - 0xed);
        u = [0_u8; 32];
        if let Some(first) = u.first_mut() {
            *first = low;
        }
    }
    u
}

/// X25519 of a secret scalar and a u-coordinate, returning a zeroizing shared value.
///
/// `mul_clamped` takes its scalar by value, so one transient stack copy of the
/// secret remains outside our control; every value we hold is zeroizing.
fn x25519(secret: &Zeroizing<[u8; 32]>, point: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let product = Zeroizing::new(MontgomeryPoint(*point).mul_clamped(**secret));
    let mut shared = Zeroizing::new([0_u8; 32]);
    shared.copy_from_slice(product.as_bytes());
    shared
}

/// X25519 public key of a secret scalar.
fn x25519_base(secret: &Zeroizing<[u8; 32]>) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(**secret).to_bytes()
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
    let ephemeral = x25519_base(&ephemeral_secret);
    let shared = x25519(&ephemeral_secret, &recipient.key);
    drop(ephemeral_secret);
    if *shared == [0_u8; 32] {
        return Err("age X25519 shared secret is zero");
    }
    let wrap_key = stanza_wrap_key(&shared, &ephemeral, &recipient.key)?;
    drop(shared);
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

/// Longest accepted identity file; `age-keygen` writes about 190 bytes.
pub const MAX_IDENTITY_FILE: u64 = 4096;
const SECRET_HRP: &str = "age-secret-key-";

/// An age X25519 identity (`AGE-SECRET-KEY-1...`), held only in zeroizing memory.
pub struct Identity {
    secret: Zeroizing<[u8; 32]>,
}

impl Identity {
    /// Generate a throwaway identity from the OS CSPRNG.
    #[cfg(test)]
    pub fn generate() -> Result<Self, &'static str> {
        Ok(Self {
            secret: random::<32>()?,
        })
    }

    /// Parse the standard `AGE-SECRET-KEY-1...` encoding.
    ///
    /// # Errors
    /// Refuses another human-readable part, a bad checksum, and a payload other than 32 bytes.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        if starts_with_ignoring_case(text, PQ_IDENTITY_PREFIX) {
            return Err(PQ_IDENTITY_REFUSAL);
        }
        let (hrp, mut data) = bech32::decode(text).map_err(|_| "malformed age identity")?;
        if hrp != SECRET_HRP {
            data.zeroize();
            return Err("not an age X25519 identity (expected AGE-SECRET-KEY-1...)");
        }
        let secret: Result<[u8; 32], _> = data.as_slice().try_into();
        data.zeroize();
        Ok(Self {
            secret: Zeroizing::new(secret.map_err(|_| "age identity must carry 32 bytes")?),
        })
    }

    /// Read an `age-keygen` identity file: exactly one `AGE-SECRET-KEY-1...` line,
    /// plus blank and `#` comment lines.
    ///
    /// # Errors
    /// Refuses a symlink, a non-regular file, a file not owned by this user, a file
    /// any group or other user can access, an oversized file, and any content other
    /// than exactly one X25519 identity. Errors never echo file content.
    pub fn read_file(path: &Path) -> Result<Self, String> {
        let shown = path.display();
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        let flags = i32::try_from(flags.bits()).map_err(|_| "unsupported open flags".to_owned())?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
            .map_err(|error| format!("{shown}: could not open age identity file: {error}"))?;
        let metadata = file
            .metadata()
            .map_err(|error| format!("{shown}: could not inspect age identity file: {error}"))?;
        if !metadata.file_type().is_file() {
            return Err(format!("{shown}: age identity must be a regular file"));
        }
        if metadata.uid() != rustix::process::geteuid().as_raw() {
            return Err(format!("{shown}: age identity file is not owned by this user"));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(format!(
                "{shown}: age identity file is accessible to group or others; chmod 600 it"
            ));
        }
        if metadata.len() > MAX_IDENTITY_FILE {
            return Err(format!("{shown}: age identity file is too large"));
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            usize::try_from(MAX_IDENTITY_FILE + 1).unwrap_or(4097),
        ));
        Read::by_ref(&mut file)
            .take(MAX_IDENTITY_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("{shown}: could not read age identity file: {error}"))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_IDENTITY_FILE {
            return Err(format!("{shown}: age identity file is too large"));
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| format!("{shown}: age identity file is not UTF-8"))?;
        let mut found: Option<Self> = None;
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if found.is_some() {
                return Err(format!("{shown}: age identity file must hold exactly one identity"));
            }
            found = Some(Self::parse(line).map_err(|cause| format!("{shown}: {cause}"))?);
        }
        found.ok_or_else(|| format!("{shown}: age identity file holds no identity"))
    }

    /// The identity in `age-keygen` file format, for writing test fixtures.
    #[cfg(test)]
    pub fn to_file_text(&self) -> Result<Zeroizing<String>, &'static str> {
        let recipient = self.recipient()?;
        let secret = Zeroizing::new(bech32::encode(SECRET_HRP, self.secret.as_ref())?.to_ascii_uppercase());
        Ok(Zeroizing::new(format!(
            "# created: test-only\n# public key: {}\n{}\n",
            recipient.as_str(),
            secret.as_str()
        )))
    }

    /// The matching recipient.
    ///
    /// # Errors
    /// Fails only if the derived key cannot be encoded, which a valid identity never causes.
    pub fn recipient(&self) -> Result<Recipient, &'static str> {
        let key = x25519_base(&self.secret);
        Recipient::parse(&bech32::encode(RECIPIENT_HRP, &key)?)
    }

    /// Unwrap one X25519 stanza body to the 16-byte file key.
    ///
    /// # Errors
    /// Refuses noncanonical base64, a zero shared secret, and a stanza for another identity.
    pub fn unwrap_stanza(&self, ephemeral_b64: &[u8], body_b64: &[u8]) -> Result<Zeroizing<[u8; 16]>, &'static str> {
        let ephemeral = decode_exact::<32>(ephemeral_b64)?;
        let body = decode_exact::<32>(body_b64)?;
        let own = x25519_base(&self.secret);
        let shared = x25519(&self.secret, &ephemeral);
        if *shared == [0_u8; 32] {
            return Err("age X25519 shared secret is zero");
        }
        let wrap_key = stanza_wrap_key(&shared, &ephemeral, &own)?;
        drop(shared);
        let file_key = Zeroizing::new(
            cipher(&wrap_key)?
                .decrypt(&[0_u8; 12].into(), &body[..])
                .map_err(|_| "age identity does not match this file")?,
        );
        Ok(Zeroizing::new(
            file_key.as_slice().try_into().map_err(|_| "invalid age file key")?,
        ))
    }

    /// Decrypt a bounded age v1 file with exactly one X25519 stanza and one final chunk.
    ///
    /// # Errors
    /// Refuses other layouts, oversized input, a stanza for another identity, and any
    /// header or payload authentication failure.
    pub fn decrypt(&self, input: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
        if input.len() > MAX_FILE {
            return Err("age file exceeds share size limit");
        }
        let body = input
            .strip_prefix(HEADER_PREFIX)
            .ok_or("not a single-stanza age X25519 file")?;
        let ephemeral_b64 = body.get(..43).ok_or("truncated age stanza")?;
        let body = body
            .get(43..)
            .and_then(|rest| rest.strip_prefix(b"\n"))
            .ok_or("malformed age X25519 stanza")?;
        let wrapped_b64 = body.get(..43).ok_or("truncated age stanza")?;
        let rest = body
            .get(43..)
            .and_then(|rest| rest.strip_prefix(b"\n--- "))
            .ok_or("not a single-stanza age X25519 file")?;
        let mac_b64 = rest.get(..43).ok_or("truncated age MAC")?;
        let payload = rest
            .get(43..)
            .and_then(|rest| rest.strip_prefix(b"\n"))
            .ok_or("truncated age MAC")?;
        if payload.len() < 16 + 16 || payload.len() > 16 + MAX_PLAINTEXT + 16 {
            return Err("invalid age payload length");
        }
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
        if plaintext.is_empty() {
            return Err("empty age payload");
        }
        Ok(Zeroizing::new(plaintext))
    }
}
