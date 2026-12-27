//! Key agreement whose answer crosses the bus encrypted.
//!
//! A discrete TPM sits on a bus that someone with the open machine can listen
//! to. `ECDH_ZGen` answers with the very secret that opens a vault entry, so
//! it runs in an HMAC session salted to the parent key: only this process and
//! the TPM holding the parent know the session key, the answer is XOR-encrypted
//! under it (TPM 2.0 Part 1, "Parameter Encryption"), and both directions are
//! authenticated. The parent is the one pinned in the stored record.

use hmac::{Hmac, KeyInit, Mac};
use p256::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    super::{
        DeviceKeyError,
        custody::{CustodyError, UnavailableReason},
    },
    client::{ECDH_ZGEN, NULL_HANDLE, START_AUTH_SESSION, Tpm},
    template::{ALG_SHA256, ALG_XOR, PublicArea, coordinates, point},
    wire::{Malformed, Reader, put_sized},
};

const NONCE_BYTES: usize = 32;
const SESSION_HMAC: u8 = 0x00;
const CONTINUE_SESSION: u8 = 0x01;
/// The TPM encrypts the first parameter of its response.
const ENCRYPT_RESPONSE: u8 = 0x40;
const ATTRIBUTES: u8 = CONTINUE_SESSION | ENCRYPT_RESPONSE;
const KEY_ATTEMPTS: usize = 32;

/// A loaded object and the public area its name comes from.
pub struct Loaded<'a> {
    pub handle: u32,
    pub public: &'a PublicArea,
}

/// TPM 2.0 Part 1 `KDFa` with HMAC-SHA-256, for `bytes` of output.
pub fn kdf_a(key: &[u8], label: &[u8], u: &[u8], v: &[u8], bytes: usize) -> Result<Zeroizing<Vec<u8>>, Malformed> {
    let bits = u32::try_from(bytes * 8).map_err(|_| Malformed)?;
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.next_multiple_of(32)));
    for counter in 1_u32.. {
        if out.len() >= bytes {
            break;
        }
        let block = authenticate(key, &[&counter.to_be_bytes(), label, &[0], u, v, &bits.to_be_bytes()])?;
        out.extend_from_slice(block.as_ref());
    }
    out.truncate(bytes);
    Ok(out)
}

/// TPM 2.0 Part 1 `KDFe` with SHA-256, for one digest of output.
pub fn kdf_e(z: &[u8; 32], label: &[u8], u: &[u8; 32], v: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(1_u32.to_be_bytes());
    hash.update(z);
    hash.update(label);
    hash.update([0]);
    hash.update(u);
    hash.update(v);
    Zeroizing::new(hash.finalize().into())
}

fn mac(key: &[u8], parts: &[&[u8]]) -> Result<Hmac<Sha256>, Malformed> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Malformed)?;
    for part in parts {
        mac.update(part);
    }
    Ok(mac)
}

fn authenticate(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>, Malformed> {
    Ok(Zeroizing::new(mac(key, parts)?.finalize().into_bytes().into()))
}

/// The x coordinate two P-256 keys agree on.
pub fn agreed_x(secret: &SecretKey, peer: &PublicKey) -> Zeroizing<[u8; 32]> {
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    let mut raw = Zeroizing::new([0_u8; 32]);
    raw.copy_from_slice(shared.raw_secret_bytes());
    raw
}

/// A fresh key from the operating system's random source.
pub fn random_key() -> Result<SecretKey, DeviceKeyError> {
    for _attempt in 0..KEY_ATTEMPTS {
        let mut scalar = Zeroizing::new([0_u8; 32]);
        getrandom::fill(scalar.as_mut()).map_err(|_| DeviceKeyError::Random)?;
        if let Ok(key) = SecretKey::from_slice(scalar.as_ref()) {
            return Ok(key);
        }
    }
    Err(DeviceKeyError::Random)
}

fn random_nonce() -> Result<[u8; NONCE_BYTES], DeviceKeyError> {
    let mut nonce = [0_u8; NONCE_BYTES];
    getrandom::fill(&mut nonce).map_err(|_| DeviceKeyError::Random)?;
    Ok(nonce)
}

/// The salt secret and the ephemeral point that carries it to the parent.
///
/// TPM firmware disagrees on whether a leading zero byte of a coordinate is
/// kept when it is hashed, so a draw that has one is thrown away.
fn salt(parent: &PublicArea) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), CustodyError> {
    let (parent_x, _) = coordinates(&parent.key).map_err(UnavailableReason::from)?;
    for _attempt in 0..KEY_ATTEMPTS {
        let ephemeral = random_key()?;
        let (x, y) = coordinates(&ephemeral.public_key()).map_err(UnavailableReason::from)?;
        let z = agreed_x(&ephemeral, &parent.key);
        if z.first() == Some(&0) || x.first() == Some(&0) {
            continue;
        }
        let mut carried = Vec::with_capacity(68);
        put_sized(&mut carried, &x).map_err(UnavailableReason::from)?;
        put_sized(&mut carried, &y).map_err(UnavailableReason::from)?;
        return Ok((kdf_e(&z, b"SECRET", &x, &parent_x), carried));
    }
    Err(DeviceKeyError::Random.into())
}

struct Session {
    handle: u32,
    key: Zeroizing<Vec<u8>>,
    nonce_tpm: Vec<u8>,
}

fn start(tpm: &mut Tpm, parent: &Loaded<'_>) -> Result<Session, CustodyError> {
    let (salt, carried) = salt(parent.public)?;
    let nonce = random_nonce()?;
    let answer = || -> Result<Session, UnavailableReason> {
        let mut body = Vec::with_capacity(128);
        body.extend_from_slice(&parent.handle.to_be_bytes());
        body.extend_from_slice(&NULL_HANDLE.to_be_bytes());
        put_sized(&mut body, &nonce)?;
        put_sized(&mut body, &carried)?;
        body.push(SESSION_HMAC);
        for word in [ALG_XOR, ALG_SHA256, ALG_SHA256] {
            body.extend_from_slice(&word.to_be_bytes());
        }
        let response = tpm.plain(START_AUTH_SESSION, &body)?;
        let mut reader = Reader::new(&response);
        let handle = tpm.opened(&mut reader)?;
        let nonce_tpm = reader.sized(NONCE_BYTES)?.to_vec();
        reader.end()?;
        if nonce_tpm.len() < 16 {
            return Err(Malformed.into());
        }
        Ok(Session {
            handle,
            key: kdf_a(salt.as_ref(), b"ATH", &nonce_tpm, &nonce, 32)?,
            nonce_tpm,
        })
    }();
    Ok(answer?)
}

/// The raw P-256 shared secret between the loaded `key` and `peer`.
pub fn agree(
    tpm: &mut Tpm,
    parent: &Loaded<'_>,
    key: &Loaded<'_>,
    peer: &PublicKey,
) -> Result<Zeroizing<[u8; 32]>, CustodyError> {
    let session = start(tpm, parent)?;
    let nonce = random_nonce()?;
    Ok(exchange(tpm, &session, key, peer, &nonce)?)
}

fn exchange(
    tpm: &mut Tpm,
    session: &Session,
    key: &Loaded<'_>,
    peer: &PublicKey,
    nonce: &[u8; NONCE_BYTES],
) -> Result<Zeroizing<[u8; 32]>, UnavailableReason> {
    let code = ECDH_ZGEN.to_be_bytes();
    let (x, y) = coordinates(peer)?;
    let mut input = Vec::with_capacity(68);
    put_sized(&mut input, &x)?;
    put_sized(&mut input, &y)?;
    let mut parameters = Vec::with_capacity(70);
    put_sized(&mut parameters, &input)?;

    let mut hash = Sha256::new();
    hash.update(code);
    hash.update(key.public.name());
    hash.update(&parameters);
    let command_hash: [u8; 32] = hash.finalize().into();
    let proof = authenticate(&session.key, &[&command_hash, nonce, &session.nonce_tpm, &[ATTRIBUTES]])?;
    let mut authorization = session.handle.to_be_bytes().to_vec();
    put_sized(&mut authorization, nonce)?;
    authorization.push(ATTRIBUTES);
    put_sized(&mut authorization, proof.as_ref())?;

    let answer = tpm.with_sessions(ECDH_ZGEN, key.handle, &authorization, &parameters, false)?;
    // The TPM hashes the response as it was sent, still encrypted.
    let mut hash = Sha256::new();
    hash.update(0_u32.to_be_bytes());
    hash.update(code);
    hash.update(&answer.parameters);
    let response_hash: [u8; 32] = hash.finalize().into();
    mac(
        &session.key,
        &[&response_hash, &answer.nonce, nonce, &[answer.attributes]],
    )?
    .verify_slice(&answer.hmac)
    .map_err(|_| Malformed)?;
    // Without this bit the TPM would have answered in clear.
    if answer.attributes & ENCRYPT_RESPONSE == 0 {
        return Err(Malformed.into());
    }

    let mut reader = Reader::new(&answer.parameters);
    let mut shared = Zeroizing::new(reader.sized(68)?.to_vec());
    reader.end()?;
    let mask = kdf_a(&session.key, b"XOR", &answer.nonce, nonce, shared.len())?;
    shared
        .iter_mut()
        .zip(mask.iter())
        .for_each(|(byte, mask)| *byte ^= mask);
    let mut reader = Reader::new(&shared);
    let (x, y) = (Zeroizing::new(reader.integer()?), Zeroizing::new(reader.integer()?));
    reader.end()?;
    point(&x, &y)?;
    Ok(x)
}
