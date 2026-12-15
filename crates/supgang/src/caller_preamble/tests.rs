use super::{
    CallerIdentity, CallerKind, FLAG_DEVICE_GUEST, HEADER_BYTES, MAX_FRAME_BYTES, PreambleError, PreambleVersion,
    encode, parse,
};
use crate::{ids::NodeId, profile::PeerName};

fn counting_node() -> NodeId {
    let mut bytes = [0_u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::try_from(index).unwrap_or(0);
    }
    NodeId::from_bytes(bytes)
}

/// The published golden vector; docs/integration/remap-caller-identity.md
/// repeats it, so a change here is a protocol change.
const MEMBER_SOLIS_V1: &str = concat!(
    "53474944",                                                         // "SGID"
    "01",                                                               // version 1
    "01",                                                               // flags: member
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", // node ID
    "0005",                                                             // name length 5
    "536f6c6973",                                                       // "Solis"
);

#[test]
fn a_member_frame_matches_the_golden_vector() -> Result<(), Box<dyn std::error::Error>> {
    let caller = CallerIdentity::member(counting_node(), Some(PeerName::new("Solis")?));
    let frame = encode(PreambleVersion::V1, &caller);
    assert_eq!(hex::encode(frame.as_bytes()), MEMBER_SOLIS_V1);
    assert_eq!(frame.as_bytes().len(), HEADER_BYTES + 5);
    let parsed = parse(frame.as_bytes())?;
    assert_eq!(parsed.kind, CallerKind::Member);
    assert_eq!(parsed.node, counting_node());
    assert_eq!(parsed.name, "Solis");
    assert_eq!(parsed.consumed, 45);
    Ok(())
}

#[test]
fn an_unnamed_member_frame_is_exactly_the_forty_byte_header() -> Result<(), Box<dyn std::error::Error>> {
    let frame = encode(PreambleVersion::V1, &CallerIdentity::member(counting_node(), None));
    assert_eq!(frame.as_bytes().len(), 40);
    assert_eq!(
        hex::encode(frame.as_bytes()),
        format!("534749440101{}0000", hex::encode(counting_node().as_bytes()))
    );
    assert_eq!(parse(frame.as_bytes())?.name, "");
    Ok(())
}

#[test]
fn a_device_guest_sets_only_the_guest_flag() -> Result<(), Box<dyn std::error::Error>> {
    let caller = CallerIdentity::device_guest(counting_node(), Some(PeerName::new("NanoKVM")?));
    let frame = encode(PreambleVersion::V1, &caller);
    assert_eq!(frame.as_bytes().get(5), Some(&FLAG_DEVICE_GUEST));
    assert_eq!(parse(frame.as_bytes())?.kind, CallerKind::DeviceGuest);
    Ok(())
}

#[test]
fn the_longest_signed_name_fits_the_frame_bound() -> Result<(), Box<dyn std::error::Error>> {
    let name = "n".repeat(63);
    let frame = encode(
        PreambleVersion::V1,
        &CallerIdentity::member(counting_node(), Some(PeerName::new(name.clone())?)),
    );
    assert_eq!(frame.as_bytes().len(), MAX_FRAME_BYTES);
    assert_eq!(parse(frame.as_bytes())?.name, name);
    Ok(())
}

#[test]
fn the_reference_reader_rejects_malformed_frames() -> Result<(), Box<dyn std::error::Error>> {
    let caller = CallerIdentity::member(counting_node(), Some(PeerName::new("Solis")?));
    let good = encode(PreambleVersion::V1, &caller).as_bytes().to_vec();
    let altered = |offset: usize, value: u8| {
        let mut bytes = good.clone();
        if let Some(byte) = bytes.get_mut(offset) {
            *byte = value;
        }
        parse(&bytes)
    };
    assert_eq!(parse(good.get(..44).unwrap_or(&[])), Err(PreambleError::Truncated));
    assert_eq!(altered(0, b'X'), Err(PreambleError::Magic));
    assert_eq!(altered(4, 2), Err(PreambleError::Version));
    assert_eq!(altered(5, 0), Err(PreambleError::Flags));
    assert_eq!(altered(5, 0b11), Err(PreambleError::Flags));
    assert_eq!(altered(5, 0b101), Err(PreambleError::Flags));
    assert_eq!(altered(39, 64), Err(PreambleError::Name));
    assert_eq!(altered(40, 0xff), Err(PreambleError::Name));
    // Caller bytes that follow the frame are not part of it.
    let mut followed = good.clone();
    followed.extend_from_slice(b"caller bytes");
    assert_eq!(parse(&followed)?.consumed, good.len());
    Ok(())
}

#[test]
fn only_the_versions_this_build_writes_parse() {
    assert_eq!(PreambleVersion::parse("v1"), Ok(PreambleVersion::V1));
    assert_eq!(PreambleVersion::parse("v2"), Err(PreambleError::Version));
    assert_eq!(PreambleVersion::parse("V1"), Err(PreambleError::Version));
    assert_eq!(PreambleVersion::V1.label(), "v1");
}
