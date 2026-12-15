//! Fixed-size owner-socket request codec.

use super::{
    ControlError, ControlRequest, NodeId, REQUEST_ADD_MAPPED, REQUEST_ADVERTISE, REQUEST_AGENT_KEYGEN,
    REQUEST_AGENT_SIGN, REQUEST_CONNECT, REQUEST_EXPOSE, REQUEST_EXPOSURES, REQUEST_IMPORT, REQUEST_INVITE,
    REQUEST_MAGIC, REQUEST_NAME_SET, REQUEST_PEERS, REQUEST_PUBLISH, REQUEST_RESOLVE, REQUEST_RESTART, REQUEST_REVOKE,
    REQUEST_STATUS, REQUEST_TUNNEL_LIMITS, REQUEST_UNADVERTISE, REQUEST_UPDATE,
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
        ControlRequest::Connect { target, name } => {
            bytes.push(REQUEST_CONNECT);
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
        REQUEST_CONNECT if bytes.len() == REQUEST_MAGIC.len() + 1 + 48 => {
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
        REQUEST_INVITE..=REQUEST_UNADVERTISE => decode_root(command, bytes.get(HEADER..).unwrap_or(&[])),
        _ => Err(ControlError::InvalidRequest),
    }
}
