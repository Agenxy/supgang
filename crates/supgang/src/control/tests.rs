use std::{
    fs,
    os::unix::{fs::symlink, net::UnixListener as BlockingUnixListener},
};

use super::{
    ControlError, ControlListener, ControlReply, ControlRequest, ErrorCode, PEER_AT_CAPACITY, decode_request,
    encode_request, request, request_within,
};
use crate::{ids::NodeId, settings::LostLimits};
use std::os::unix::fs::PermissionsExt;

#[test]
fn request_encoding_is_canonical_and_bounded() -> Result<(), Box<dyn std::error::Error>> {
    for request in [
        ControlRequest::Restart,
        ControlRequest::Status,
        ControlRequest::Peers,
        ControlRequest::Exposures,
        ControlRequest::GangNames,
        ControlRequest::Resolve(NodeId::from_bytes([7_u8; 32])),
        ControlRequest::Revoke(NodeId::from_bytes([8_u8; 32])),
        ControlRequest::Update {
            target: NodeId::from_bytes([9_u8; 32]),
            digest: [10_u8; 32],
        },
        ControlRequest::TunnelLimits {
            per_peer: 40,
            total: 64,
            idle_seconds: 86_400,
        },
        ControlRequest::GangNameSet {
            name: crate::gang_name::GangName::parse("nas")?,
            target: NodeId::from_bytes([11_u8; 32]),
            replace: true,
        },
        ControlRequest::GangNameRemove(crate::gang_name::GangName::parse("office-mac")?),
        ControlRequest::Block {
            target: NodeId::from_bytes([12_u8; 32]),
            blocked: true,
            lost: LostLimits::Refuse,
        },
        ControlRequest::Block {
            target: NodeId::from_bytes([12_u8; 32]),
            blocked: false,
            lost: LostLimits::Forget,
        },
        ControlRequest::BlockedMembers,
        ControlRequest::Connect {
            target: NodeId::from_bytes([13_u8; 32]),
            name: *b"remap\0\0\0\0\0\0\0\0\0\0\0",
            framed: false,
        },
        ControlRequest::Connect {
            target: NodeId::from_bytes([13_u8; 32]),
            name: *b"remap\0\0\0\0\0\0\0\0\0\0\0",
            framed: true,
        },
    ] {
        let encoded = encode_request(request.clone());
        assert_eq!(decode_request(&encoded)?, request);
    }
    assert!(matches!(decode_request(b""), Err(ControlError::InvalidRequest)));
    let mut truncated = encode_request(ControlRequest::TunnelLimits {
        per_peer: 1,
        total: 1,
        idle_seconds: 60,
    });
    truncated.pop();
    assert!(matches!(decode_request(&truncated), Err(ControlError::InvalidRequest)));
    let mut trailing = encode_request(ControlRequest::Status);
    trailing.push(0);
    assert!(matches!(decode_request(&trailing), Err(ControlError::InvalidRequest)));
    // Only two bits carry the owner's choices.
    let mut undecided = encode_request(ControlRequest::Block {
        target: NodeId::from_bytes([12_u8; 32]),
        blocked: true,
        lost: LostLimits::Forget,
    });
    *undecided.last_mut().ok_or("empty request")? = 4;
    assert!(matches!(decode_request(&undecided), Err(ControlError::InvalidRequest)));
    // A gang name on the control socket must already be canonical.
    let mut uppercase = encode_request(ControlRequest::GangNameRemove(crate::gang_name::GangName::parse(
        "nas",
    )?));
    let last = uppercase.last_mut().ok_or("empty request")?;
    *last = b'S';
    assert!(matches!(decode_request(&uppercase), Err(ControlError::InvalidRequest)));
    Ok(())
}

#[test]
fn gang_name_requests_have_their_own_command_bytes() -> Result<(), Box<dyn std::error::Error>> {
    use crate::relay_grant::GrantRequest;
    let command = |request: ControlRequest| encode_request(request).get(8).copied();
    let gang = [
        command(ControlRequest::GangNameSet {
            name: crate::gang_name::GangName::parse("nas")?,
            target: NodeId::from_bytes([1_u8; 32]),
            replace: false,
        }),
        command(ControlRequest::GangNameRemove(crate::gang_name::GangName::parse(
            "nas",
        )?)),
        command(ControlRequest::GangNames),
    ];
    assert_eq!(gang, [Some(18), Some(19), Some(20)]);
    let others = [
        command(ControlRequest::Relay(GrantRequest::Revoke(NodeId::from_bytes(
            [2_u8; 32],
        )))),
        command(ControlRequest::RelayStatus),
        command(ControlRequest::Exposures),
        command(ControlRequest::Restart),
    ];
    assert!(others.iter().all(|other| !gang.contains(other)));
    Ok(())
}

#[test]
fn relay_grant_requests_round_trip_and_refuse_out_of_range_limits() -> Result<(), Box<dyn std::error::Error>> {
    use crate::relay_grant::GrantRequest;
    let grant = GrantRequest::Grant {
        node_id: NodeId::from_bytes([3_u8; 32]),
        days: 30,
        max_flows: 8,
        max_mbit: 20,
    };
    for request in [
        ControlRequest::Relay(grant),
        ControlRequest::Relay(GrantRequest::Revoke(NodeId::from_bytes([4_u8; 32]))),
        ControlRequest::RelayStatus,
    ] {
        assert_eq!(decode_request(&encode_request(request.clone()))?, request);
    }
    for out_of_range in [
        GrantRequest::Grant {
            node_id: NodeId::from_bytes([3_u8; 32]),
            days: 0,
            max_flows: 8,
            max_mbit: 20,
        },
        GrantRequest::Grant {
            node_id: NodeId::from_bytes([3_u8; 32]),
            days: 30,
            max_flows: 33,
            max_mbit: 20,
        },
        GrantRequest::Grant {
            node_id: NodeId::from_bytes([3_u8; 32]),
            days: 30,
            max_flows: 8,
            max_mbit: 1001,
        },
    ] {
        assert!(matches!(
            decode_request(&encode_request(ControlRequest::Relay(out_of_range))),
            Err(ControlError::InvalidRequest)
        ));
    }
    let mut trailing = encode_request(ControlRequest::Relay(grant));
    trailing.push(0);
    assert!(matches!(decode_request(&trailing), Err(ControlError::InvalidRequest)));
    Ok(())
}

#[test]
fn expose_target_requests_round_trip_and_reject_ambiguous_targets() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{
        caller_preamble::PreambleVersion,
        record::ServiceName,
        tunnel_policy::{Exposure, ExposureTarget, UnixTarget},
    };
    let unix = Exposure {
        name: ServiceName::new("remap")?,
        target: ExposureTarget::Unix(UnixTarget::new("/Users/owner/Library/Remap/write.sock")?),
        identity_preamble: Some(PreambleVersion::V1),
        only: None,
    };
    let loopback = Exposure {
        identity_preamble: None,
        ..Exposure::loopback(ServiceName::new("ssh")?, 22)
    };
    for exposure in [unix.clone(), loopback] {
        let request = ControlRequest::ExposeTarget { exposure };
        assert_eq!(decode_request(&encode_request(request.clone()))?, request);
    }
    let good = encode_request(ControlRequest::ExposeTarget { exposure: unix });
    let altered = |offset: usize, value: u8| {
        let mut bytes = good.clone();
        if let Some(byte) = bytes.get_mut(offset) {
            *byte = value;
        }
        decode_request(&bytes)
    };
    // After the 9-byte header: name 16, kind, preamble, port 2, path length.
    assert!(matches!(altered(25, 3), Err(ControlError::InvalidRequest)));
    assert!(matches!(altered(26, 2), Err(ControlError::InvalidRequest)));
    assert!(matches!(altered(28, 1), Err(ControlError::InvalidRequest)));
    assert!(matches!(altered(29, 1), Err(ControlError::InvalidRequest)));
    assert!(matches!(altered(30, b'.'), Err(ControlError::InvalidRequest)));
    let mut trailing = good;
    trailing.push(b'x');
    assert!(matches!(decode_request(&trailing), Err(ControlError::InvalidRequest)));
    Ok(())
}

#[test]
fn limited_exposure_requests_round_trip_and_never_decode_to_every_member() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{
        record::ServiceName,
        tunnel_policy::{Exposure, OnlyMembers},
    };
    let members = OnlyMembers::new(vec![NodeId::from_bytes([3; 32]), NodeId::from_bytes([4; 32])])?;
    let limited = Exposure {
        only: Some(members),
        ..Exposure::loopback(ServiceName::new("web")?, 8080)
    };
    let opened = Exposure::loopback(ServiceName::new("web")?, 8080);
    for request in [
        ControlRequest::ExposeAccess {
            exposure: limited.clone(),
            open: false,
        },
        ControlRequest::ExposeAccess {
            exposure: opened.clone(),
            open: true,
        },
    ] {
        assert_eq!(decode_request(&encode_request(request.clone()))?, request);
    }
    let good = encode_request(ControlRequest::ExposeAccess {
        exposure: limited,
        open: false,
    });
    let altered = |offset: usize, value: u8| {
        let mut bytes = good.clone();
        if let Some(byte) = bytes.get_mut(offset) {
            *byte = value;
        }
        decode_request(&bytes)
    };
    // After the 9-byte header: access, then the member count.
    for (offset, value) in [(9, 0), (9, 1), (9, 3), (10, 0), (10, 1), (10, 3), (10, 17)] {
        assert!(
            matches!(altered(offset, value), Err(ControlError::InvalidRequest)),
            "{offset} {value}"
        );
    }
    // A limit with no member, and an opening that names one.
    let empty = encode_request(ControlRequest::ExposeAccess {
        exposure: opened.clone(),
        open: false,
    });
    assert!(matches!(decode_request(&empty), Err(ControlError::InvalidRequest)));
    let mut naming = encode_request(ControlRequest::ExposeAccess {
        exposure: opened,
        open: true,
    });
    if let Some(count) = naming.get_mut(10) {
        *count = 1;
    }
    naming.splice(11..11, [3; 32]);
    assert!(matches!(decode_request(&naming), Err(ControlError::InvalidRequest)));
    let mut trailing = good;
    trailing.push(b'x');
    assert!(matches!(decode_request(&trailing), Err(ControlError::InvalidRequest)));
    Ok(())
}

#[test]
fn the_largest_exposure_listing_fits_one_control_reply() -> Result<(), Box<dyn std::error::Error>> {
    use crate::{
        caller_preamble::PreambleVersion,
        record::ServiceName,
        tunnel_policy::{
            Exposure, ExposureSnapshot, ExposureTarget, MAX_ONLY_MEMBERS, OnlyMembers, TunnelPolicy, UnixTarget,
        },
    };
    let mut policy = TunnelPolicy::default();
    // Every path byte is a quote, which JSON escapes to two bytes.
    let longest = format!("/{}", "\"".repeat(crate::tunnel_policy::MAX_UNIX_PATH_BYTES - 1));
    let members = (0..MAX_ONLY_MEMBERS)
        .map(|index| u8::try_from(index).map(|index| NodeId::from_bytes([index; 32])))
        .collect::<Result<Vec<_>, _>>()?;
    for index in 0..16 {
        policy.upsert(Exposure {
            name: ServiceName::new(format!("service-name-{index:03}"))?,
            target: ExposureTarget::Unix(UnixTarget::new(longest.clone())?),
            identity_preamble: Some(PreambleVersion::V1),
            only: Some(OnlyMembers::new(members.clone())?),
        })?;
    }
    let reply = ControlReply::Exposures {
        value: ExposureSnapshot::from_policy(&policy, Some(usize::MAX)),
    };
    let bytes = serde_json::to_vec(&reply)?;
    assert!(bytes.len() <= super::MAX_RESPONSE_BYTES, "{}", bytes.len());
    Ok(())
}

#[test]
fn member_sign_control_request_rejects_trailing_or_changed_length() -> Result<(), Box<dyn std::error::Error>> {
    let request = crate::agent_sign_protocol::SignRequest {
        nonce: [1; 32],
        purpose: "build".to_owned(),
        context: "build.stage".to_owned(),
        digest: [2; 32],
        expires_at: 100,
    };
    let encoded = request.encode()?;
    let mut padded = [0_u8; crate::agent_sign_protocol::MAX_REQUEST_BYTES];
    padded
        .get_mut(..encoded.len())
        .ok_or("invalid length")?
        .copy_from_slice(&encoded);
    let bytes = encode_request(ControlRequest::AgentSign {
        target: NodeId::from_bytes([3; 32]),
        request: Box::new(padded),
        length: u16::try_from(encoded.len())?,
    });
    assert!(matches!(decode_request(&bytes)?, ControlRequest::AgentSign { .. }));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(decode_request(&trailing), Err(ControlError::InvalidRequest)));
    let mut changed_length = bytes;
    let length = changed_length.get_mut(41..43).ok_or("missing length")?;
    length.copy_from_slice(&1_u16.to_be_bytes());
    assert!(matches!(
        decode_request(&changed_length),
        Err(ControlError::InvalidRequest)
    ));
    Ok(())
}

#[test]
fn member_keygen_control_request_rejects_trailing_or_changed_length() -> Result<(), Box<dyn std::error::Error>> {
    let request = crate::agent_keygen_protocol::KeygenRequest {
        ssh: false,
        nonce: [1; 32],
        purpose: "build".to_owned(),
        note: "stage".to_owned(),
        policy: crate::vault::AgentPolicy::new(vec!["build.stage".to_owned()], None)?,
        expires_at: 100,
    };
    let encoded = request.encode()?;
    let mut padded = Box::new([0_u8; crate::agent_keygen_protocol::MAX_REQUEST_BYTES]);
    padded
        .get_mut(..encoded.len())
        .ok_or("keygen request too large")?
        .copy_from_slice(&encoded);
    let bytes = encode_request(ControlRequest::AgentKeygen {
        target: NodeId::from_bytes([3; 32]),
        request: padded,
        length: u16::try_from(encoded.len())?,
    });
    assert!(matches!(decode_request(&bytes)?, ControlRequest::AgentKeygen { .. }));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(decode_request(&trailing), Err(ControlError::InvalidRequest)));
    let mut changed = bytes;
    changed
        .get_mut(41..43)
        .ok_or("missing request length")?
        .copy_from_slice(&1_u16.to_be_bytes());
    assert!(matches!(decode_request(&changed), Err(ControlError::InvalidRequest)));
    Ok(())
}

#[test]
fn listener_rejects_symlink_and_cleans_only_its_socket() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let state_directory = temporary.path().join("state");
    fs::create_dir(&state_directory)?;
    fs::set_permissions(&state_directory, fs::Permissions::from_mode(0o700))?;
    let socket = state_directory.join(super::CONTROL_SOCKET_FILE_NAME);
    let target = temporary.path().join("target");
    fs::write(&target, b"protected")?;
    symlink(&target, &socket)?;
    assert!(matches!(
        ControlListener::bind(&state_directory),
        Err(ControlError::UnsafeSocketPath)
    ));
    fs::remove_file(&socket)?;
    let runtime = crate::transport::build_runtime()?;
    let _runtime_guard = runtime.enter();
    let listener = ControlListener::bind(&state_directory)?;
    assert!(socket.exists());
    drop(listener);
    assert!(!socket.exists());
    assert_eq!(fs::read(target)?, b"protected");
    Ok(())
}

#[test]
fn client_treats_a_safe_stale_socket_as_service_stopped() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let state_directory = temporary.path().join("state");
    fs::create_dir(&state_directory)?;
    fs::set_permissions(&state_directory, fs::Permissions::from_mode(0o700))?;
    let socket = state_directory.join(super::CONTROL_SOCKET_FILE_NAME);
    let listener = BlockingUnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    drop(listener);

    assert!(request(&state_directory, ControlRequest::Status)?.is_none());
    assert!(socket.exists());
    Ok(())
}

#[test]
fn tunnel_setup_gives_up_at_its_callers_deadline() -> Result<(), Box<dyn std::error::Error>> {
    // `connect` retries setup while a peer reconnects; a retry that starts
    // just before its deadline must not then wait a full setup timeout.
    let temporary = crate::storage::test_tempdir()?;
    let state_directory = temporary.path().join("state");
    fs::create_dir(&state_directory)?;
    fs::set_permissions(&state_directory, fs::Permissions::from_mode(0o700))?;
    let socket = state_directory.join(super::CONTROL_SOCKET_FILE_NAME);
    let _silent = BlockingUnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;

    let started = std::time::Instant::now();
    let deadline = started + std::time::Duration::from_millis(300);
    let result = super::connect_service_by(
        &state_directory,
        crate::ids::NodeId::from_bytes([7; 32]),
        [0; 16],
        deadline,
    );
    let elapsed = started.elapsed();
    let Err(message) = result else {
        return Err("a silent service admitted a tunnel".into());
    };
    assert!(message.message.contains("did not answer within 1 s"), "{message}");
    assert_eq!(message.class, Some(crate::error_class::ErrorClass::ServiceUnresponsive));
    assert!(elapsed < std::time::Duration::from_secs(1), "waited {elapsed:?}");
    let passed = super::connect_service_by(
        &state_directory,
        crate::ids::NodeId::from_bytes([7; 32]),
        [0; 16],
        std::time::Instant::now(),
    );
    assert!(passed.is_err());
    Ok(())
}

#[test]
fn a_reply_that_trickles_in_cannot_stretch_the_setup_deadline() -> Result<(), Box<dyn std::error::Error>> {
    // A per-read timeout would restart with every byte; the deadline must not.
    use std::io::{Read, Write};
    let temporary = crate::storage::test_tempdir()?;
    let state_directory = temporary.path().join("state");
    fs::create_dir(&state_directory)?;
    fs::set_permissions(&state_directory, fs::Permissions::from_mode(0o700))?;
    let socket = state_directory.join(super::CONTROL_SOCKET_FILE_NAME);
    let listener = BlockingUnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    let service = std::thread::spawn(move || -> std::io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        let mut request = [0_u8; 64];
        let _read = stream.read(&mut request)?;
        // A frame header announcing 64 bytes, then one byte every 100 ms.
        stream.write_all(&64_u32.to_be_bytes())?;
        for _ in 0..30 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if stream.write_all(b" ").is_err() {
                break;
            }
        }
        Ok(())
    });

    let started = std::time::Instant::now();
    let deadline = started + std::time::Duration::from_millis(500);
    let result = super::connect_service_by(
        &state_directory,
        crate::ids::NodeId::from_bytes([7; 32]),
        [0; 16],
        deadline,
    );
    let elapsed = started.elapsed();
    assert!(result.is_err(), "a trickled, incomplete reply admitted a tunnel");
    assert!(elapsed < std::time::Duration::from_millis(900), "waited {elapsed:?}");
    drop(result);
    service.join().map_err(|_| "service thread panicked")??;
    Ok(())
}

#[test]
fn a_service_that_accepts_but_never_answers_is_reported_as_unresponsive() -> Result<(), Box<dyn std::error::Error>> {
    // A heavily loaded computer can leave the service unscheduled after the
    // kernel has accepted the connection. The owner must be told that, within
    // the bound, rather than see a generic socket failure.
    let temporary = crate::storage::test_tempdir()?;
    let state_directory = temporary.path().join("state");
    fs::create_dir(&state_directory)?;
    fs::set_permissions(&state_directory, fs::Permissions::from_mode(0o700))?;
    let socket = state_directory.join(super::CONTROL_SOCKET_FILE_NAME);
    let _silent = BlockingUnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;

    let started = std::time::Instant::now();
    let result = request_within(
        &state_directory,
        ControlRequest::Status,
        std::time::Duration::from_secs(1),
    );
    let elapsed = started.elapsed();
    let Err(error) = result else {
        return Err("a silent service produced a reply".into());
    };
    assert!(
        matches!(error, ControlError::Unresponsive { seconds: 1 }),
        "unexpected error: {error:?}"
    );
    assert!(error.to_string().contains("did not answer within 1 s"), "{error}");
    assert!(elapsed < std::time::Duration::from_secs(3), "waited {elapsed:?}");
    Ok(())
}

/// Local clients branch on `code`, never on `message`, so the field must be
/// stable on the wire, absent when unclassified, and readable both by older
/// clients (which ignore it) and by this client facing a newer service.
#[test]
fn error_code_is_stable_optional_and_forward_compatible() -> Result<(), Box<dyn std::error::Error>> {
    let coded = serde_json::to_value(ControlReply::coded(ErrorCode::PeerAtCapacity, PEER_AT_CAPACITY))?;
    assert_eq!(
        coded,
        serde_json::json!({"response": "error", "code": "peer_at_capacity", "message": PEER_AT_CAPACITY})
    );
    let plain = serde_json::to_value(ControlReply::error("x".to_owned()))?;
    assert_eq!(plain, serde_json::json!({"response": "error", "message": "x"}));

    let older: ControlReply = serde_json::from_str(r#"{"response":"error","message":"x"}"#)?;
    assert!(matches!(older, ControlReply::Error { code: None, ref message } if message == "x"));
    let newer: ControlReply = serde_json::from_str(r#"{"response":"error","code":"from_the_future","message":"x"}"#)?;
    assert!(matches!(
        newer,
        ControlReply::Error {
            code: Some(ErrorCode::Unknown),
            ..
        }
    ));

    for (code, wire) in [
        (ErrorCode::PeerAtCapacity, "peer_at_capacity"),
        (ErrorCode::PeerFull, "peer_full"),
        (ErrorCode::RuntimeFull, "runtime_full"),
        (ErrorCode::SessionFailed, "session_failed"),
        (ErrorCode::NotConnected, "not_connected"),
        (ErrorCode::AuthorizationLapsed, "authorization_lapsed"),
        (ErrorCode::Revoked, "revoked"),
        (ErrorCode::Refused, "refused"),
        (ErrorCode::UpstreamUnavailable, "upstream_unavailable"),
        (ErrorCode::InvalidName, "invalid_name"),
    ] {
        assert_eq!(serde_json::to_value(code)?, serde_json::json!(wire));
    }
    Ok(())
}

#[test]
fn a_framed_tunnel_falls_back_to_raw_bytes_on_a_service_that_predates_it() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::{Read, Write};
    let temporary = crate::storage::test_tempdir()?;
    let state_directory = temporary.path().join("state");
    fs::create_dir(&state_directory)?;
    fs::set_permissions(&state_directory, fs::Permissions::from_mode(0o700))?;
    let socket = state_directory.join(super::CONTROL_SOCKET_FILE_NAME);
    let listener = BlockingUnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    let reply = |stream: &mut std::os::unix::net::UnixStream, reply: &ControlReply| -> std::io::Result<()> {
        let bytes = serde_json::to_vec(reply)?;
        stream.write_all(&u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes())?;
        stream.write_all(&bytes)
    };
    // An older service: it does not know the framed request, then serves the
    // unframed one and closes after its answer.
    let service = std::thread::spawn(move || -> Result<Vec<bool>, String> {
        let mut framed = Vec::new();
        for answer in [false, true] {
            let (mut stream, _) = listener.accept().map_err(|error| error.to_string())?;
            let mut header = [0_u8; 4];
            stream.read_exact(&mut header).map_err(|error| error.to_string())?;
            let mut request = vec![0_u8; usize::try_from(u32::from_be_bytes(header)).unwrap_or(0)];
            stream.read_exact(&mut request).map_err(|error| error.to_string())?;
            match decode_request(&request).map_err(|error| error.to_string())? {
                ControlRequest::Connect { framed: asked, .. } => framed.push(asked),
                other => return Err(format!("unexpected request {other:?}")),
            }
            if answer {
                reply(&mut stream, &ControlReply::Connected).map_err(|error| error.to_string())?;
                stream.write_all(b"raw answer").map_err(|error| error.to_string())?;
            } else {
                reply(
                    &mut stream,
                    &ControlReply::error(super::INVALID_REQUEST_MESSAGE.to_owned()),
                )
                .map_err(|error| error.to_string())?;
            }
        }
        Ok(framed)
    });
    let name = crate::tunnel_policy::encoded_name(&crate::record::ServiceName::new("remap")?);
    let mut tunnel = super::connect_tunnel(&state_directory, NodeId::from_bytes([7; 32]), name)?;
    // macOS refuses to set an option on a socket whose far end already
    // closed; the read then returns at once and needs no timeout.
    let _far_end_open = tunnel.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let mut received = Vec::new();
    tunnel.read_to_end(&mut received)?;
    assert_eq!(received, b"raw answer");
    let (_, framed) = tunnel.into_parts();
    assert!(!framed, "a fallback tunnel claimed to report an abnormal end");
    assert_eq!(service.join().map_err(|_| "service thread panicked")??, [true, false]);
    Ok(())
}
