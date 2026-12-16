//! Codec round trips and bounds for the root operations (ADR 0017, P1).

use super::{
    ControlError, ControlReply, ControlRequest, ErrorCode, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
    MAX_ROOT_REPLY_FILE_BYTES, decode_request, encode_request,
};
use crate::{
    candidate::{CandidateKind, CandidateTransport, EndpointCandidate},
    contact::{MAX_CONTACT_BYTES, PeerContact, encode_contact},
    ids::NodeId,
    invitation::encode_join_request,
    profile::PeerName,
    record::{Capabilities, EndpointClaims, ServiceAdvert, ServiceName},
};

type Error = Box<dyn std::error::Error>;

fn join_request_bytes() -> Result<(Vec<u8>, NodeId, tempfile::TempDir), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let request = crate::state::create_join_request(temporary.path().join("joiner"))?;
    let node = NodeId::from_verifying_key(&request.device_verifying_key);
    Ok((encode_join_request(&request)?, node, temporary))
}

fn contact_bytes() -> Result<(Vec<u8>, tempfile::TempDir), Error> {
    let temporary = crate::storage::test_tempdir()?;
    let mut state = crate::state::initialize(temporary.path().join("founder"))?;
    let transport = crate::transport::TransportIdentity::generate()?;
    let now = 1_000;
    let endpoint = state.sign_endpoint_record(
        PeerName::new("Root")?,
        transport.key_id(),
        EndpointClaims {
            candidates: vec![EndpointCandidate::new(
                CandidateKind::Local,
                CandidateTransport::QuicV1,
                std::net::SocketAddr::from(([192, 168, 1, 2], 44_330)),
            )?],
            capabilities: Capabilities::NONE,
            services: Vec::new(),
        },
        now,
        now + 3_600,
    )?;
    let membership = state.local_membership().cloned().ok_or("no membership")?;
    Ok((encode_contact(&PeerContact { membership, endpoint })?, temporary))
}

fn root_requests() -> Result<(Vec<ControlRequest>, Vec<tempfile::TempDir>), Error> {
    let (request, node, joiner) = join_request_bytes()?;
    let (contact, founder) = contact_bytes()?;
    Ok((
        vec![
            ControlRequest::Invite {
                expected_node: node,
                days: 365,
                introducer: true,
                request,
            },
            ControlRequest::Publish {
                hours: 24,
                port: 44_330,
            },
            ControlRequest::Import { contact },
            ControlRequest::NameSet {
                name: PeerName::new("Mac mini")?,
            },
            ControlRequest::Advertise {
                advert: ServiceAdvert::new("dibs".to_owned(), 7_443, &"ab".repeat(32))?,
            },
            ControlRequest::Unadvertise {
                name: ServiceName::new("dibs")?,
            },
        ],
        vec![joiner, founder],
    ))
}

#[test]
fn root_requests_round_trip_canonically_within_the_request_bound() -> Result<(), Error> {
    let (requests, _directories) = root_requests()?;
    // The wire bytes are pinned: 14 through 17 are the expose-target and
    // relay requests and 18 through 20 the gang-name requests on `main`.
    let mut commands = Vec::new();
    for request in requests {
        assert!(request.is_root_operation());
        let encoded = encode_request(request.clone());
        commands.push(encoded.get(8).copied());
        assert!(encoded.len() <= MAX_REQUEST_BYTES, "{request:?}");
        assert_eq!(decode_request(&encoded)?, request);
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(decode_request(&trailing), Err(ControlError::InvalidRequest)));
        let mut truncated = encoded;
        truncated.pop();
        assert!(matches!(decode_request(&truncated), Err(ControlError::InvalidRequest)));
    }
    assert_eq!(commands, [21, 22, 23, 24, 25, 26].map(Some));
    // Relay grant and gang-name changes share the one slot; reads and the emergency
    // revocation path do not.
    let member = NodeId::from_bytes([1; 32]);
    let gang = crate::gang_name::GangName::parse("lab")?;
    for request in [
        ControlRequest::Relay(crate::relay_grant::GrantRequest::Revoke(member)),
        ControlRequest::GangNameSet {
            name: gang.clone(),
            target: member,
            replace: false,
        },
        ControlRequest::GangNameRemove(gang),
    ] {
        assert!(request.is_root_operation());
    }
    for request in [
        ControlRequest::Status,
        ControlRequest::RelayStatus,
        ControlRequest::Revoke(member),
    ] {
        assert!(!request.is_root_operation());
    }
    Ok(())
}

#[test]
fn root_requests_refuse_values_outside_their_bounds() -> Result<(), Error> {
    let (request, node, _joiner) = join_request_bytes()?;
    for days in [0, 3_651] {
        let bytes = encode_request(ControlRequest::Invite {
            expected_node: node,
            days,
            introducer: false,
            request: request.clone(),
        });
        assert!(
            matches!(decode_request(&bytes), Err(ControlError::InvalidRequest)),
            "{days}"
        );
    }
    for hours in [0, 169] {
        let bytes = encode_request(ControlRequest::Publish { hours, port: 1 });
        assert!(
            matches!(decode_request(&bytes), Err(ControlError::InvalidRequest)),
            "{hours}"
        );
    }
    // An unknown invite flag, a malformed join request and a malformed contact.
    let mut flagged = encode_request(ControlRequest::Invite {
        expected_node: node,
        days: 1,
        introducer: false,
        request: request.clone(),
    });
    let flag = flagged.get_mut(9 + 32 + 2).ok_or("no flag")?;
    *flag = 2;
    assert!(matches!(decode_request(&flagged), Err(ControlError::InvalidRequest)));
    let mut corrupted = request;
    if let Some(last) = corrupted.last_mut() {
        *last ^= 1;
    }
    let bytes = encode_request(ControlRequest::Invite {
        expected_node: node,
        days: 1,
        introducer: false,
        request: corrupted,
    });
    assert!(matches!(decode_request(&bytes), Err(ControlError::InvalidRequest)));
    Ok(())
}

#[test]
fn root_requests_refuse_malformed_files_names_and_ports() -> Result<(), Error> {
    let oversized = encode_request(ControlRequest::Import {
        contact: vec![0; MAX_CONTACT_BYTES + 1],
    });
    assert!(matches!(decode_request(&oversized), Err(ControlError::InvalidRequest)));
    let garbage = encode_request(ControlRequest::Import { contact: vec![0; 64] });
    assert!(matches!(decode_request(&garbage), Err(ControlError::InvalidRequest)));
    // A name outside the portable policy is refused by the codec, not the service.
    let mut name = encode_request(ControlRequest::NameSet {
        name: PeerName::new("abc")?,
    });
    if let Some(last) = name.last_mut() {
        *last = b'\n';
    }
    assert!(matches!(decode_request(&name), Err(ControlError::InvalidRequest)));
    // Port zero is not an advertisement.
    let mut advert = encode_request(ControlRequest::Advertise {
        advert: ServiceAdvert::new("dibs".to_owned(), 1, &"cd".repeat(32))?,
    });
    advert.get_mut(9..11).ok_or("no port")?.copy_from_slice(&[0, 0]);
    assert!(matches!(decode_request(&advert), Err(ControlError::InvalidRequest)));
    Ok(())
}

#[test]
fn the_largest_file_replies_fit_the_response_bound() -> Result<(), Error> {
    let invited = ControlReply::Invited {
        hive_id: "a".repeat(64),
        node_id: "b".repeat(64),
        bundle: "c".repeat(2 * MAX_ROOT_REPLY_FILE_BYTES),
    };
    assert!(serde_json::to_vec(&invited)?.len() <= MAX_RESPONSE_BYTES);
    let published = ControlReply::Published {
        node_id: "b".repeat(64),
        sequence: u64::MAX,
        expires_at: u64::MAX,
        candidate_count: usize::MAX,
        contact: "d".repeat(2 * MAX_CONTACT_BYTES),
    };
    assert!(serde_json::to_vec(&published)?.len() <= MAX_RESPONSE_BYTES);
    Ok(())
}

#[test]
fn a_busy_root_operation_has_a_stable_code_an_older_client_reads_as_unknown() -> Result<(), Error> {
    let reply = ControlReply::coded(ErrorCode::RootOperationBusy, "busy");
    let text = serde_json::to_string(&reply)?;
    assert!(text.contains("\"code\":\"root_operation_busy\""), "{text}");
    let unknown: ErrorCode = serde_json::from_str("\"a_class_from_the_future\"")?;
    assert_eq!(unknown, ErrorCode::Unknown);
    Ok(())
}

#[test]
fn an_older_service_that_cannot_decode_a_root_request_means_update_the_service() -> Result<(), Error> {
    use std::{
        io::{Read, Write},
        os::unix::{fs::PermissionsExt, net::UnixListener},
    };
    let temporary = crate::storage::test_tempdir()?;
    let state_directory = temporary.path().join("state");
    std::fs::create_dir(&state_directory)?;
    std::fs::set_permissions(&state_directory, std::fs::Permissions::from_mode(0o700))?;
    let socket = state_directory.join(super::CONTROL_SOCKET_FILE_NAME);
    let listener = UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    // What an older service answers when it cannot decode a request.
    let service = std::thread::spawn(move || -> Result<(), String> {
        let (mut stream, _) = listener.accept().map_err(|error| error.to_string())?;
        let mut length = [0_u8; 4];
        stream.read_exact(&mut length).map_err(|error| error.to_string())?;
        let mut body = vec![0_u8; usize::try_from(u32::from_be_bytes(length)).map_err(|error| error.to_string())?];
        stream.read_exact(&mut body).map_err(|error| error.to_string())?;
        let reply = serde_json::to_vec(&ControlReply::error(super::INVALID_REQUEST_MESSAGE.to_owned()))
            .map_err(|error| error.to_string())?;
        let length = u32::try_from(reply.len()).map_err(|error| error.to_string())?;
        stream
            .write_all(&length.to_be_bytes())
            .and_then(|()| stream.write_all(&reply))
            .map_err(|error| error.to_string())
    });
    let reply = super::request_root(
        &state_directory,
        ControlRequest::Publish {
            hours: 24,
            port: 44_330,
        },
    )?;
    service.join().map_err(|_| "service thread panicked")??;
    let Some(ControlReply::Error { message, .. }) = reply else {
        return Err("no refusal".into());
    };
    assert_eq!(message, super::SERVICE_TOO_OLD);
    assert!(message.contains("update the service"));
    Ok(())
}
