//! Fixed-size owner-socket request codec.

use super::{
    ControlError, ControlRequest, NodeId, REQUEST_ADD_MAPPED, REQUEST_AGENT_KEYGEN, REQUEST_AGENT_SIGN,
    REQUEST_CONNECT, REQUEST_EXPOSE, REQUEST_EXPOSE_TARGET, REQUEST_EXPOSURES, REQUEST_MAGIC, REQUEST_PEERS,
    REQUEST_RELAY_GRANT, REQUEST_RELAY_REVOKE, REQUEST_RELAY_STATUS, REQUEST_RESOLVE, REQUEST_RESTART, REQUEST_REVOKE,
    REQUEST_STATUS, REQUEST_TUNNEL_LIMITS, REQUEST_UPDATE,
};
use crate::{
    caller_preamble::PreambleVersion,
    relay_grant::GrantRequest,
    tunnel_policy::{Exposure, ExposureTarget, UnixTarget},
};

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
        ControlRequest::ExposeTarget { exposure } => {
            bytes.push(REQUEST_EXPOSE_TARGET);
            encode_exposure(&exposure, &mut bytes);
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
        ControlRequest::Update { target, digest } => {
            bytes.push(REQUEST_UPDATE);
            bytes.extend_from_slice(target.as_bytes());
            bytes.extend_from_slice(&digest);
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
        _ => Err(ControlError::InvalidRequest),
    }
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

fn invalid<E>(_error: E) -> ControlError {
    ControlError::InvalidRequest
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
    })
}
