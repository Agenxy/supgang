//! Relay-grant sync frames: a datagram announcement and a bounded pull.
//!
//! The announcement is a QUIC datagram, which older runtimes discard without
//! closing the session. A member opens the pull stream only toward a peer that
//! announced, so it never sends an unknown stream kind to an older runtime.

use minicbor::{Decoder, Encoder};
use quinn::{RecvStream, SendStream};
use thiserror::Error;

use super::{SignedRelayGrants, decode_signed_relay_grants, encode_signed_relay_grants};

/// Largest announcement datagram accepted.
pub const MAX_ANNOUNCE_BYTES: usize = 64;
/// Largest pull request or reply frame accepted.
pub const MAX_PULL_FRAME_BYTES: usize = 4 * 1024;

const ANNOUNCE_VERSION: u8 = 1;
const ANNOUNCE_KIND: u8 = 4;
const ANNOUNCE_FIELDS: u64 = 4;
const PULL_VERSION: u8 = 1;

/// A peer's statement of which grant list it holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Announcement {
    /// Serial of the held list; zero when the peer holds none.
    pub serial: u64,
    /// SHA-256 of the held signed list; zero when the peer holds none.
    pub digest: [u8; 32],
}

impl Announcement {
    /// The announcement for an optional held list.
    ///
    /// # Errors
    ///
    /// Rejects a held list that cannot be canonically encoded.
    pub fn for_held(held: Option<&SignedRelayGrants>) -> Result<Self, WireError> {
        Ok(match held {
            Some(signed) => Self {
                serial: signed.list.serial,
                digest: signed.digest().map_err(|_| WireError::Malformed)?,
            },
            None => Self {
                serial: 0,
                digest: [0; 32],
            },
        })
    }
}

/// A relay-grant sync frame failure.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum WireError {
    /// A frame was malformed, non-canonical, or of an unknown version.
    #[error("relay grant sync frame is malformed")]
    Malformed,
    /// A frame exceeded its fixed bound.
    #[error("relay grant sync frame exceeds its limit")]
    Oversized,
    /// QUIC stream I/O failed.
    #[error("relay grant sync transport failed")]
    Transport,
}

/// Encodes one canonical announcement datagram.
///
/// # Errors
///
/// Returns an error only if canonical encoding fails.
pub fn encode_announcement(announcement: &Announcement) -> Result<Vec<u8>, WireError> {
    let mut output = Vec::with_capacity(MAX_ANNOUNCE_BYTES);
    let mut encoder = Encoder::new(&mut output);
    encoder.array(ANNOUNCE_FIELDS).map_err(|_| WireError::Malformed)?;
    encoder.u8(ANNOUNCE_VERSION).map_err(|_| WireError::Malformed)?;
    encoder.u8(ANNOUNCE_KIND).map_err(|_| WireError::Malformed)?;
    encoder.u64(announcement.serial).map_err(|_| WireError::Malformed)?;
    encoder.bytes(&announcement.digest).map_err(|_| WireError::Malformed)?;
    if output.len() > MAX_ANNOUNCE_BYTES {
        return Err(WireError::Oversized);
    }
    Ok(output)
}

/// Decodes one canonical announcement datagram.
///
/// # Errors
///
/// Rejects any other datagram, including rendezvous and release frames.
pub fn decode_announcement(input: &[u8]) -> Result<Announcement, WireError> {
    if input.is_empty() || input.len() > MAX_ANNOUNCE_BYTES {
        return Err(WireError::Oversized);
    }
    let mut decoder = Decoder::new(input);
    let malformed = |_| WireError::Malformed;
    // The kind is read and checked on its own, whatever the field count, so
    // another datagram kind (such as the gang-name announce) is refused
    // outright rather than by its shape.
    let fields = decoder.array().map_err(malformed)?;
    let version = decoder.u8().map_err(malformed)?;
    if decoder.u8().map_err(malformed)? != ANNOUNCE_KIND
        || version != ANNOUNCE_VERSION
        || fields != Some(ANNOUNCE_FIELDS)
    {
        return Err(WireError::Malformed);
    }
    let serial = decoder.u64().map_err(malformed)?;
    let digest: [u8; 32] = decoder
        .bytes()
        .map_err(malformed)?
        .try_into()
        .map_err(|_| WireError::Malformed)?;
    if decoder.position() != input.len() || (serial == 0) != (digest == [0; 32]) {
        return Err(WireError::Malformed);
    }
    let announcement = Announcement { serial, digest };
    if encode_announcement(&announcement)? != input {
        return Err(WireError::Malformed);
    }
    Ok(announcement)
}

/// Asks the peer for its list if it is newer than `have_serial`. The returned
/// list is decoded but unverified; the caller verifies it against its root.
///
/// # Errors
///
/// Rejects malformed or oversized replies and failed stream I/O.
pub async fn pull(
    send: &mut SendStream,
    receive: &mut RecvStream,
    have_serial: u64,
) -> Result<Option<SignedRelayGrants>, WireError> {
    write_frame(send, &encode_request(have_serial)?).await?;
    send.finish().map_err(|_| WireError::Transport)?;
    decode_reply(&read_frame(receive).await?)
}

/// Answers one pull with the held list when it is newer than the puller's.
///
/// # Errors
///
/// Rejects a malformed request and failed stream I/O.
pub async fn serve(
    send: &mut SendStream,
    receive: &mut RecvStream,
    held: Option<&SignedRelayGrants>,
) -> Result<(), WireError> {
    let have_serial = decode_request(&read_frame(receive).await?)?;
    let newer = held.filter(|signed| signed.list.serial > have_serial);
    write_frame(send, &encode_reply(newer)?).await?;
    send.finish().map_err(|_| WireError::Transport)
}

pub(super) fn encode_request(have_serial: u64) -> Result<Vec<u8>, WireError> {
    let mut output = Vec::with_capacity(16);
    let mut encoder = Encoder::new(&mut output);
    encoder.array(2).map_err(|_| WireError::Malformed)?;
    encoder.u8(PULL_VERSION).map_err(|_| WireError::Malformed)?;
    encoder.u64(have_serial).map_err(|_| WireError::Malformed)?;
    Ok(output)
}

pub(super) fn decode_request(input: &[u8]) -> Result<u64, WireError> {
    let mut decoder = Decoder::new(input);
    let malformed = |_| WireError::Malformed;
    if decoder.array().map_err(malformed)? != Some(2) || decoder.u8().map_err(malformed)? != PULL_VERSION {
        return Err(WireError::Malformed);
    }
    let have_serial = decoder.u64().map_err(malformed)?;
    if decoder.position() != input.len() || encode_request(have_serial)? != input {
        return Err(WireError::Malformed);
    }
    Ok(have_serial)
}

pub(super) fn encode_reply(newer: Option<&SignedRelayGrants>) -> Result<Vec<u8>, WireError> {
    let mut output = Vec::with_capacity(256);
    let mut encoder = Encoder::new(&mut output);
    encoder.array(2).map_err(|_| WireError::Malformed)?;
    encoder.u8(PULL_VERSION).map_err(|_| WireError::Malformed)?;
    match newer {
        Some(signed) => {
            let bytes = encode_signed_relay_grants(signed).map_err(|_| WireError::Malformed)?;
            encoder.bytes(&bytes).map_err(|_| WireError::Malformed)?;
        }
        None => {
            encoder.null().map_err(|_| WireError::Malformed)?;
        }
    }
    if output.len() > MAX_PULL_FRAME_BYTES {
        return Err(WireError::Oversized);
    }
    Ok(output)
}

pub(super) fn decode_reply(input: &[u8]) -> Result<Option<SignedRelayGrants>, WireError> {
    let mut decoder = Decoder::new(input);
    let malformed = |_| WireError::Malformed;
    if decoder.array().map_err(malformed)? != Some(2) || decoder.u8().map_err(malformed)? != PULL_VERSION {
        return Err(WireError::Malformed);
    }
    let newer = if decoder.datatype().map_err(malformed)? == minicbor::data::Type::Null {
        decoder.null().map_err(malformed)?;
        None
    } else {
        Some(decode_signed_relay_grants(decoder.bytes().map_err(malformed)?).map_err(|_| WireError::Malformed)?)
    };
    if decoder.position() != input.len() || encode_reply(newer.as_ref())? != input {
        return Err(WireError::Malformed);
    }
    Ok(newer)
}

async fn write_frame(send: &mut SendStream, payload: &[u8]) -> Result<(), WireError> {
    if payload.is_empty() || payload.len() > MAX_PULL_FRAME_BYTES {
        return Err(WireError::Oversized);
    }
    let length = u32::try_from(payload.len()).map_err(|_| WireError::Oversized)?;
    send.write_all(&length.to_be_bytes())
        .await
        .map_err(|_| WireError::Transport)?;
    send.write_all(payload).await.map_err(|_| WireError::Transport)
}

async fn read_frame(receive: &mut RecvStream) -> Result<Vec<u8>, WireError> {
    let mut length = [0_u8; 4];
    receive
        .read_exact(&mut length)
        .await
        .map_err(|_| WireError::Transport)?;
    let length = usize::try_from(u32::from_be_bytes(length)).map_err(|_| WireError::Oversized)?;
    if !(1..=MAX_PULL_FRAME_BYTES).contains(&length) {
        return Err(WireError::Oversized);
    }
    let mut payload = vec![0_u8; length];
    receive
        .read_exact(&mut payload)
        .await
        .map_err(|_| WireError::Transport)?;
    Ok(payload)
}
