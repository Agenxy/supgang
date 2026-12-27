//! Fixed-size owner-socket request codec.

use super::{
    ControlError, ControlRequest, NodeId, REQUEST_ADD_MAPPED, REQUEST_ADVERTISE, REQUEST_AGENT_KEYGEN,
    REQUEST_AGENT_SIGN, REQUEST_BLOCK, REQUEST_BLOCKED_MEMBERS, REQUEST_CONNECT, REQUEST_CONNECT_FRAMED,
    REQUEST_EXPOSE, REQUEST_EXPOSE_ACCESS, REQUEST_EXPOSE_TARGET, REQUEST_EXPOSURES, REQUEST_GANG_NAME_REMOVE,
    REQUEST_GANG_NAME_SET, REQUEST_GANG_NAMES, REQUEST_IMPORT, REQUEST_INVITE, REQUEST_MAGIC, REQUEST_NAME_SET,
    REQUEST_PEERS, REQUEST_PUBLISH, REQUEST_RELAY_GRANT, REQUEST_RELAY_REVOKE, REQUEST_RELAY_STATUS, REQUEST_RESOLVE,
    REQUEST_RESTART, REQUEST_REVOKE, REQUEST_STATUS, REQUEST_TUNNEL_LIMITS, REQUEST_UNADVERTISE, REQUEST_UPDATE,
};
use crate::{
    caller_preamble::PreambleVersion,
    relay_grant::GrantRequest,
    settings::LostLimits,
    tunnel_policy::{Exposure, ExposureTarget, OnlyMembers, UnixTarget},
};
use crate::{
    contact::MAX_CONTACT_BYTES,
    invitation::MAX_JOIN_REQUEST_BYTES,
    profile::PeerName,
    record::{ServiceAdvert, ServiceName},
};

const INVITE_INTRODUCER: u8 = 1;
const HEADER: usize = REQUEST_MAGIC.len() + 1;

/// Appends a length-prefixed field; callers bound `value` below `u16::MAX`.
fn push_bytes(bytes: &mut Vec<u8>, value: &[u8]) {
    let length = u16::try_from(value.len()).unwrap_or(u16::MAX);
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(value.get(..usize::from(length)).unwrap_or(&[]));
}

/// Reads fields front to back; every read is bounded by the frame.
struct Fields<'a> {
    rest: &'a [u8],
}

impl<'a> Fields<'a> {
    const fn take(&mut self, count: usize) -> Result<&'a [u8], ControlError> {
        if self.rest.len() < count {
            return Err(ControlError::InvalidRequest);
        }
        let (head, tail) = self.rest.split_at(count);
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ControlError> {
        self.take(N)?.try_into().map_err(|_| ControlError::InvalidRequest)
    }

    fn u16(&mut self) -> Result<u16, ControlError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn bytes(&mut self, maximum: usize) -> Result<&'a [u8], ControlError> {
        let length = usize::from(self.u16()?);
        if length == 0 || length > maximum {
            return Err(ControlError::InvalidRequest);
        }
        self.take(length)
    }

    fn text(&mut self, maximum: usize) -> Result<&'a str, ControlError> {
        std::str::from_utf8(self.bytes(maximum)?).map_err(|_| ControlError::InvalidRequest)
    }

    fn finish<T>(&self, value: T) -> Result<T, ControlError> {
        if self.rest.is_empty() {
            Ok(value)
        } else {
            Err(ControlError::InvalidRequest)
        }
    }
}

fn invalid<E>(_error: E) -> ControlError {
    ControlError::InvalidRequest
}

/// Decodes the root operations, whose bodies are length-prefixed and
/// re-validated here so the service never acts on a malformed field.
fn decode_root(command: u8, body: &[u8]) -> Result<ControlRequest, ControlError> {
    let mut fields = Fields { rest: body };
    let request = match command {
        REQUEST_INVITE => {
            let expected_node = NodeId::from_bytes(fields.array()?);
            let days = fields.u16()?;
            let flags = fields.array::<1>()?[0];
            if flags & !INVITE_INTRODUCER != 0 || !(1..=3_650).contains(&days) {
                return Err(ControlError::InvalidRequest);
            }
            let request = fields.bytes(MAX_JOIN_REQUEST_BYTES)?;
            crate::invitation::decode_join_request(request).map_err(invalid)?;
            ControlRequest::Invite {
                expected_node,
                days,
                introducer: flags & INVITE_INTRODUCER != 0,
                request: request.to_vec(),
            }
        }
        REQUEST_PUBLISH => {
            let hours = fields.u16()?;
            let port = fields.u16()?;
            if !(1..=168).contains(&hours) {
                return Err(ControlError::InvalidRequest);
            }
            ControlRequest::Publish { hours, port }
        }
        REQUEST_IMPORT => {
            let contact = fields.bytes(MAX_CONTACT_BYTES)?;
            crate::contact::decode_contact(contact).map_err(invalid)?;
            ControlRequest::Import {
                contact: contact.to_vec(),
            }
        }
        REQUEST_NAME_SET => {
            let name = PeerName::new(fields.text(crate::profile::MAX_PEER_NAME_BYTES)?).map_err(invalid)?;
            ControlRequest::NameSet { name }
        }
        REQUEST_ADVERTISE => {
            let port = fields.u16()?;
            let key_pin = fields.array::<32>()?;
            let name = ServiceName::new(fields.text(crate::record::MAX_SERVICE_NAME_BYTES)?).map_err(invalid)?;
            let advert = ServiceAdvert { name, port, key_pin };
            advert.validate().map_err(invalid)?;
            ControlRequest::Advertise { advert }
        }
        REQUEST_UNADVERTISE => ControlRequest::Unadvertise {
            name: ServiceName::new(fields.text(crate::record::MAX_SERVICE_NAME_BYTES)?).map_err(invalid)?,
        },
        _ => return Err(ControlError::InvalidRequest),
    };
    fields.finish(request)
}

pub(super) fn encode_request(request: ControlRequest) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(REQUEST_MAGIC.len() + 1 + 32);
    bytes.extend_from_slice(REQUEST_MAGIC);
    match request {
        ControlRequest::AddMapped { address } => {
            bytes.push(REQUEST_ADD_MAPPED);
            bytes.extend_from_slice(&address.ip().octets());
            bytes.extend_from_slice(&address.port().to_be_bytes());
        }
        ControlRequest::Connect { target, name, framed } => {
            bytes.push(if framed {
                REQUEST_CONNECT_FRAMED
            } else {
                REQUEST_CONNECT
            });
            bytes.extend_from_slice(target.as_bytes());
            bytes.extend_from_slice(&name);
        }
        ControlRequest::AgentSign {
            target,
            request,
            length,
        } => {
            bytes.push(REQUEST_AGENT_SIGN);
            bytes.extend_from_slice(target.as_bytes());
            bytes.extend_from_slice(&length.to_be_bytes());
            bytes.extend_from_slice(request.get(..usize::from(length)).unwrap_or(&[]));
        }
        ControlRequest::AgentKeygen {
            target,
            request,
            length,
        } => {
            bytes.push(REQUEST_AGENT_KEYGEN);
            bytes.extend_from_slice(target.as_bytes());
            bytes.extend_from_slice(&length.to_be_bytes());
            bytes.extend_from_slice(request.get(..usize::from(length)).unwrap_or(&[]));
        }
        ControlRequest::Expose { name, port } => {
            bytes.push(REQUEST_EXPOSE);
            bytes.extend_from_slice(&name);
            bytes.extend_from_slice(&port.to_be_bytes());
        }
        ControlRequest::ExposeTarget { exposure } => {
            bytes.push(REQUEST_EXPOSE_TARGET);
            encode_exposure(&exposure, &mut bytes);
        }
        ControlRequest::ExposeAccess { exposure, open } => {
            bytes.push(REQUEST_EXPOSE_ACCESS);
            encode_access(&exposure, open, &mut bytes);
        }
        ControlRequest::TunnelLimits {
            per_peer,
            total,
            idle_seconds,
        } => {
            bytes.push(REQUEST_TUNNEL_LIMITS);
            bytes.extend_from_slice(&per_peer.to_be_bytes());
            bytes.extend_from_slice(&total.to_be_bytes());
            bytes.extend_from_slice(&idle_seconds.to_be_bytes());
        }
        ControlRequest::Restart => bytes.push(REQUEST_RESTART),
        ControlRequest::Exposures => bytes.push(REQUEST_EXPOSURES),
        ControlRequest::RelayStatus => bytes.push(REQUEST_RELAY_STATUS),
        ControlRequest::GangNames => bytes.push(REQUEST_GANG_NAMES),
        ControlRequest::Status => bytes.push(REQUEST_STATUS),
        ControlRequest::Peers => bytes.push(REQUEST_PEERS),
        ControlRequest::Resolve(node_id) => {
            bytes.push(REQUEST_RESOLVE);
            bytes.extend_from_slice(node_id.as_bytes());
        }
        ControlRequest::Revoke(node_id) => {
            bytes.push(REQUEST_REVOKE);
            bytes.extend_from_slice(node_id.as_bytes());
        }
        ControlRequest::Block { target, blocked, lost } => {
            bytes.push(REQUEST_BLOCK);
            bytes.extend_from_slice(target.as_bytes());
            bytes.push(u8::from(blocked) | (u8::from(lost == LostLimits::Forget) << 1));
        }
        ControlRequest::BlockedMembers => bytes.push(REQUEST_BLOCKED_MEMBERS),
        ControlRequest::Relay(GrantRequest::Grant {
            node_id,
            days,
            max_flows,
            max_mbit,
        }) => {
            bytes.push(REQUEST_RELAY_GRANT);
            bytes.extend_from_slice(node_id.as_bytes());
            bytes.extend_from_slice(&days.to_be_bytes());
            bytes.extend_from_slice(&max_flows.to_be_bytes());
            bytes.extend_from_slice(&max_mbit.to_be_bytes());
        }
        ControlRequest::Relay(GrantRequest::Revoke(node_id)) => {
            bytes.push(REQUEST_RELAY_REVOKE);
            bytes.extend_from_slice(node_id.as_bytes());
        }
        ControlRequest::GangNameSet { name, target, replace } => {
            bytes.push(REQUEST_GANG_NAME_SET);
            bytes.extend_from_slice(target.as_bytes());
            bytes.push(u8::from(replace));
            push_gang_name(&mut bytes, &name);
        }
        ControlRequest::GangNameRemove(name) => {
            bytes.push(REQUEST_GANG_NAME_REMOVE);
            push_gang_name(&mut bytes, &name);
        }
        ControlRequest::Update { target, digest } => {
            bytes.push(REQUEST_UPDATE);
            bytes.extend_from_slice(target.as_bytes());
            bytes.extend_from_slice(&digest);
        }
        ControlRequest::Invite {
            expected_node,
            days,
            introducer,
            request,
        } => {
            bytes.push(REQUEST_INVITE);
            bytes.extend_from_slice(expected_node.as_bytes());
            bytes.extend_from_slice(&days.to_be_bytes());
            bytes.push(if introducer { INVITE_INTRODUCER } else { 0 });
            push_bytes(&mut bytes, &request);
        }
        ControlRequest::Publish { hours, port } => {
            bytes.push(REQUEST_PUBLISH);
            bytes.extend_from_slice(&hours.to_be_bytes());
            bytes.extend_from_slice(&port.to_be_bytes());
        }
        ControlRequest::Import { contact } => {
            bytes.push(REQUEST_IMPORT);
            push_bytes(&mut bytes, &contact);
        }
        ControlRequest::NameSet { name } => {
            bytes.push(REQUEST_NAME_SET);
            push_bytes(&mut bytes, name.as_str().as_bytes());
        }
        ControlRequest::Advertise { advert } => {
            bytes.push(REQUEST_ADVERTISE);
            bytes.extend_from_slice(&advert.port.to_be_bytes());
            bytes.extend_from_slice(&advert.key_pin);
            push_bytes(&mut bytes, advert.name.as_str().as_bytes());
        }
        ControlRequest::Unadvertise { name } => {
            bytes.push(REQUEST_UNADVERTISE);
            push_bytes(&mut bytes, name.as_str().as_bytes());
        }
    }
    bytes
}

pub(super) fn decode_request(bytes: &[u8]) -> Result<ControlRequest, ControlError> {
    if bytes.get(..REQUEST_MAGIC.len()) != Some(REQUEST_MAGIC) {
        return Err(ControlError::InvalidRequest);
    }
    let command = bytes
        .get(REQUEST_MAGIC.len())
        .copied()
        .ok_or(ControlError::InvalidRequest)?;
    match command {
        REQUEST_ADD_MAPPED if bytes.len() == REQUEST_MAGIC.len() + 1 + 6 => {
            let raw: [u8; 4] = bytes
                .get(9..13)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            let port = bytes
                .get(13..)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            Ok(ControlRequest::AddMapped {
                address: std::net::SocketAddrV4::new(raw.into(), u16::from_be_bytes(port)),
            })
        }
        tag @ (REQUEST_CONNECT | REQUEST_CONNECT_FRAMED) if bytes.len() == REQUEST_MAGIC.len() + 1 + 48 => {
            let target = bytes
                .get(9..41)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            let name = bytes
                .get(41..)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            crate::tunnel_policy::decoded_name(name).map_err(|_| ControlError::InvalidRequest)?;
            Ok(ControlRequest::Connect {
                target: NodeId::from_bytes(target),
                name,
                framed: tag == REQUEST_CONNECT_FRAMED,
            })
        }
        REQUEST_AGENT_SIGN if bytes.len() >= REQUEST_MAGIC.len() + 1 + 32 + 2 => {
            let target: [u8; 32] = bytes
                .get(9..41)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            let length = u16::from_be_bytes(
                bytes
                    .get(41..43)
                    .ok_or(ControlError::InvalidRequest)?
                    .try_into()
                    .map_err(|_| ControlError::InvalidRequest)?,
            );
            let payload = bytes.get(43..).ok_or(ControlError::InvalidRequest)?;
            if usize::from(length) != payload.len()
                || payload.is_empty()
                || payload.len() > crate::agent_sign_protocol::MAX_REQUEST_BYTES
                || crate::agent_sign_protocol::SignRequest::decode(payload).is_err()
            {
                return Err(ControlError::InvalidRequest);
            }
            let mut request = [0_u8; crate::agent_sign_protocol::MAX_REQUEST_BYTES];
            request
                .get_mut(..payload.len())
                .ok_or(ControlError::InvalidRequest)?
                .copy_from_slice(payload);
            Ok(ControlRequest::AgentSign {
                target: NodeId::from_bytes(target),
                request: Box::new(request),
                length,
            })
        }
        REQUEST_AGENT_KEYGEN if bytes.len() >= REQUEST_MAGIC.len() + 1 + 32 + 2 => {
            let target: [u8; 32] = bytes
                .get(9..41)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            let length = u16::from_be_bytes(
                bytes
                    .get(41..43)
                    .ok_or(ControlError::InvalidRequest)?
                    .try_into()
                    .map_err(|_| ControlError::InvalidRequest)?,
            );
            let payload = bytes.get(43..).ok_or(ControlError::InvalidRequest)?;
            if usize::from(length) != payload.len()
                || payload.is_empty()
                || payload.len() > crate::agent_keygen_protocol::MAX_REQUEST_BYTES
                || crate::agent_keygen_protocol::KeygenRequest::decode(payload).is_err()
            {
                return Err(ControlError::InvalidRequest);
            }
            let mut request = Box::new([0_u8; crate::agent_keygen_protocol::MAX_REQUEST_BYTES]);
            request
                .get_mut(..payload.len())
                .ok_or(ControlError::InvalidRequest)?
                .copy_from_slice(payload);
            Ok(ControlRequest::AgentKeygen {
                target: NodeId::from_bytes(target),
                request,
                length,
            })
        }
        REQUEST_EXPOSE if bytes.len() == REQUEST_MAGIC.len() + 1 + 18 => {
            let name = bytes
                .get(9..25)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            crate::tunnel_policy::decoded_name(name).map_err(|_| ControlError::InvalidRequest)?;
            let port = bytes
                .get(25..)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            Ok(ControlRequest::Expose {
                name,
                port: u16::from_be_bytes(port),
            })
        }
        REQUEST_EXPOSE_ACCESS => decode_access(
            bytes
                .get(REQUEST_MAGIC.len() + 1..)
                .ok_or(ControlError::InvalidRequest)?,
        ),
        REQUEST_EXPOSE_TARGET => Ok(ControlRequest::ExposeTarget {
            exposure: decode_exposure(
                bytes
                    .get(REQUEST_MAGIC.len() + 1..)
                    .ok_or(ControlError::InvalidRequest)?,
            )?,
        }),
        REQUEST_TUNNEL_LIMITS if bytes.len() == REQUEST_MAGIC.len() + 1 + 8 => {
            let field = |range: std::ops::Range<usize>| bytes.get(range).ok_or(ControlError::InvalidRequest);
            let per_peer = u16::from_be_bytes(field(9..11)?.try_into().map_err(|_| ControlError::InvalidRequest)?);
            let total = u16::from_be_bytes(field(11..13)?.try_into().map_err(|_| ControlError::InvalidRequest)?);
            let idle_seconds = u32::from_be_bytes(field(13..17)?.try_into().map_err(|_| ControlError::InvalidRequest)?);
            Ok(ControlRequest::TunnelLimits {
                per_peer,
                total,
                idle_seconds,
            })
        }
        REQUEST_RESTART if bytes.len() == REQUEST_MAGIC.len() + 1 => Ok(ControlRequest::Restart),
        REQUEST_EXPOSURES if bytes.len() == REQUEST_MAGIC.len() + 1 => Ok(ControlRequest::Exposures),
        REQUEST_RELAY_STATUS if bytes.len() == REQUEST_MAGIC.len() + 1 => Ok(ControlRequest::RelayStatus),
        REQUEST_GANG_NAMES if bytes.len() == REQUEST_MAGIC.len() + 1 => Ok(ControlRequest::GangNames),
        REQUEST_STATUS if bytes.len() == REQUEST_MAGIC.len() + 1 => Ok(ControlRequest::Status),
        REQUEST_PEERS if bytes.len() == REQUEST_MAGIC.len() + 1 => Ok(ControlRequest::Peers),
        REQUEST_RESOLVE if bytes.len() == REQUEST_MAGIC.len() + 1 + 32 => {
            let raw = bytes
                .get(REQUEST_MAGIC.len() + 1..)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            Ok(ControlRequest::Resolve(NodeId::from_bytes(raw)))
        }
        REQUEST_REVOKE if bytes.len() == REQUEST_MAGIC.len() + 1 + 32 => {
            let raw = bytes
                .get(REQUEST_MAGIC.len() + 1..)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            Ok(ControlRequest::Revoke(NodeId::from_bytes(raw)))
        }
        REQUEST_RELAY_GRANT if bytes.len() == REQUEST_MAGIC.len() + 1 + 38 => {
            let field = |range: std::ops::Range<usize>| bytes.get(range).ok_or(ControlError::InvalidRequest);
            let node = field(9..41)?.try_into().map_err(|_| ControlError::InvalidRequest)?;
            let short = |range| -> Result<u16, ControlError> {
                Ok(u16::from_be_bytes(
                    field(range)?.try_into().map_err(|_| ControlError::InvalidRequest)?,
                ))
            };
            let request = GrantRequest::Grant {
                node_id: NodeId::from_bytes(node),
                days: short(41..43)?,
                max_flows: short(43..45)?,
                max_mbit: short(45..47)?,
            };
            request.validate().map_err(|_| ControlError::InvalidRequest)?;
            Ok(ControlRequest::Relay(request))
        }
        REQUEST_RELAY_REVOKE if bytes.len() == REQUEST_MAGIC.len() + 1 + 32 => {
            let raw = bytes
                .get(REQUEST_MAGIC.len() + 1..)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            Ok(ControlRequest::Relay(GrantRequest::Revoke(NodeId::from_bytes(raw))))
        }
        REQUEST_UPDATE if bytes.len() == REQUEST_MAGIC.len() + 1 + 64 => {
            let target = bytes
                .get(REQUEST_MAGIC.len() + 1..REQUEST_MAGIC.len() + 1 + 32)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            let digest = bytes
                .get(REQUEST_MAGIC.len() + 1 + 32..)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            Ok(ControlRequest::Update {
                target: NodeId::from_bytes(target),
                digest,
            })
        }
        REQUEST_GANG_NAME_SET | REQUEST_GANG_NAME_REMOVE => decode_gang_name_request(command, bytes),
        REQUEST_BLOCK => decode_block(bytes.get(HEADER..).unwrap_or(&[])),
        REQUEST_BLOCKED_MEMBERS if bytes.len() == HEADER => Ok(ControlRequest::BlockedMembers),
        REQUEST_INVITE..=REQUEST_UNADVERTISE => decode_root(command, bytes.get(HEADER..).unwrap_or(&[])),
        _ => Err(ControlError::InvalidRequest),
    }
}

/// Decodes a member and whether it is to be blocked (bit 0), and
/// whether a lost block list is forgotten (bit 1).
fn decode_block(body: &[u8]) -> Result<ControlRequest, ControlError> {
    let mut fields = Fields { rest: body };
    let target = NodeId::from_bytes(fields.array()?);
    let [choice] = fields.array()?;
    if choice > 0b11 {
        return Err(ControlError::InvalidRequest);
    }
    fields.finish(ControlRequest::Block {
        target,
        blocked: choice & 0b01 != 0,
        lost: LostLimits::from(choice & 0b10 != 0),
    })
}

const TARGET_LOOPBACK: u8 = 1;
const TARGET_UNIX: u8 = 2;
const PREAMBLE_OFF: u8 = 0;
const PREAMBLE_V1: u8 = 1;

/// Name (16), target kind (1), preamble (1), port (2, zero for a socket),
/// path length (1) and at most `unix_target::MAX_PATH_BYTES` path bytes.
fn encode_exposure(exposure: &Exposure, bytes: &mut Vec<u8>) {
    bytes.extend_from_slice(&crate::tunnel_policy::encoded_name(&exposure.name));
    let (kind, port, path) = match &exposure.target {
        ExposureTarget::Loopback(port) => (TARGET_LOOPBACK, *port, ""),
        ExposureTarget::Unix(path) => (TARGET_UNIX, 0, path.as_str()),
    };
    bytes.push(kind);
    bytes.push(match exposure.identity_preamble {
        None => PREAMBLE_OFF,
        Some(PreambleVersion::V1) => PREAMBLE_V1,
    });
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes.push(u8::try_from(path.len()).unwrap_or(0));
    bytes.extend_from_slice(path.as_bytes());
}

fn decode_exposure(bytes: &[u8]) -> Result<Exposure, ControlError> {
    let name: [u8; 16] = bytes
        .get(..16)
        .ok_or(ControlError::InvalidRequest)?
        .try_into()
        .map_err(invalid)?;
    let name = crate::tunnel_policy::decoded_name(name).map_err(invalid)?;
    let field = |index: usize| bytes.get(index).copied().ok_or(ControlError::InvalidRequest);
    let preamble = match field(17)? {
        PREAMBLE_OFF => None,
        PREAMBLE_V1 => Some(PreambleVersion::V1),
        _ => return Err(ControlError::InvalidRequest),
    };
    let port = u16::from_be_bytes([field(18)?, field(19)?]);
    let path = bytes.get(21..).ok_or(ControlError::InvalidRequest)?;
    if path.len() != usize::from(field(20)?) {
        return Err(ControlError::InvalidRequest);
    }
    let target = match field(16)? {
        TARGET_LOOPBACK if port != 0 && path.is_empty() => ExposureTarget::Loopback(port),
        TARGET_UNIX if port == 0 => {
            let path = std::str::from_utf8(path).map_err(invalid)?;
            ExposureTarget::Unix(UnixTarget::new(path).map_err(invalid)?)
        }
        _ => return Err(ControlError::InvalidRequest),
    };
    Ok(Exposure {
        name,
        target,
        identity_preamble: preamble,
        only: None,
    })
}

const ACCESS_EVERYONE: u8 = 1;
const ACCESS_ONLY: u8 = 2;

/// Access (1), member count (1), that many 32-byte node IDs, then the
/// exposure as `ExposeTarget` encodes it. Every member is counted zero
/// times and only a named list is counted from one.
fn encode_access(exposure: &Exposure, open: bool, bytes: &mut Vec<u8>) {
    let members = exposure.only.as_ref().map_or(&[][..], OnlyMembers::members);
    bytes.push(if open { ACCESS_EVERYONE } else { ACCESS_ONLY });
    bytes.push(u8::try_from(members.len()).unwrap_or(u8::MAX));
    for member in members {
        bytes.extend_from_slice(member.as_bytes());
    }
    encode_exposure(exposure, bytes);
}

fn decode_access(bytes: &[u8]) -> Result<ControlRequest, ControlError> {
    let access = bytes.first().copied().ok_or(ControlError::InvalidRequest)?;
    let count = usize::from(bytes.get(1).copied().ok_or(ControlError::InvalidRequest)?);
    let listed = bytes.get(2..2 + count * 32).ok_or(ControlError::InvalidRequest)?;
    let mut exposure = decode_exposure(bytes.get(2 + count * 32..).ok_or(ControlError::InvalidRequest)?)?;
    let open = match (access, count) {
        (ACCESS_EVERYONE, 0) => true,
        (ACCESS_ONLY, 1..=crate::tunnel_policy::MAX_ONLY_MEMBERS) => {
            let (chunks, rest) = listed.as_chunks::<32>();
            if chunks.len() != count || !rest.is_empty() {
                return Err(ControlError::InvalidRequest);
            }
            let members = chunks.iter().copied().map(NodeId::from_bytes).collect();
            exposure.only = Some(OnlyMembers::new(members).map_err(invalid)?);
            false
        }
        _ => return Err(ControlError::InvalidRequest),
    };
    Ok(ControlRequest::ExposeAccess { exposure, open })
}

/// Decodes a gang-name set (target, replace flag, name) or remove (name).
fn decode_gang_name_request(command: u8, bytes: &[u8]) -> Result<ControlRequest, ControlError> {
    match command {
        REQUEST_GANG_NAME_SET if bytes.len() > REQUEST_MAGIC.len() + 1 + 33 => {
            let target = bytes
                .get(9..41)
                .ok_or(ControlError::InvalidRequest)?
                .try_into()
                .map_err(|_| ControlError::InvalidRequest)?;
            let replace = match bytes.get(41) {
                Some(0) => false,
                Some(1) => true,
                _ => return Err(ControlError::InvalidRequest),
            };
            Ok(ControlRequest::GangNameSet {
                name: read_gang_name(bytes.get(42..).ok_or(ControlError::InvalidRequest)?)?,
                target: NodeId::from_bytes(target),
                replace,
            })
        }
        REQUEST_GANG_NAME_REMOVE if bytes.len() > REQUEST_MAGIC.len() + 1 => Ok(ControlRequest::GangNameRemove(
            read_gang_name(bytes.get(9..).ok_or(ControlError::InvalidRequest)?)?,
        )),
        _ => Err(ControlError::InvalidRequest),
    }
}

fn push_gang_name(bytes: &mut Vec<u8>, name: &crate::gang_name::GangName) {
    let text = name.as_str().as_bytes();
    bytes.push(u8::try_from(text.len()).unwrap_or(u8::MAX));
    bytes.extend_from_slice(text);
}

/// Reads one length-prefixed canonical gang name that ends the request.
fn read_gang_name(bytes: &[u8]) -> Result<crate::gang_name::GangName, ControlError> {
    let (length, text) = bytes.split_first().ok_or(ControlError::InvalidRequest)?;
    if usize::from(*length) != text.len() || text.len() > crate::gang_name::MAX_GANG_NAME_BYTES {
        return Err(ControlError::InvalidRequest);
    }
    let text = core::str::from_utf8(text).map_err(|_| ControlError::InvalidRequest)?;
    let name = crate::gang_name::GangName::parse(text).map_err(|_| ControlError::InvalidRequest)?;
    if name.as_str() != text {
        return Err(ControlError::InvalidRequest);
    }
    Ok(name)
}
