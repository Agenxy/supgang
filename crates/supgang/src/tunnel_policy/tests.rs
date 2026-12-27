use std::{fs, os::unix::fs::PermissionsExt};

use super::{
    Exposure, ExposureChange, ExposureSummary, ExposureTarget, FILE_NAME, LIMIT_KEPT, MAX_ONLY_MEMBERS, OnlyMembers,
    TunnelPolicy, UnixTarget, decoded_name, encoded_name, load, save,
};
use crate::{caller_preamble::PreambleVersion, record::ServiceName, state};

fn loopback_port(policy: &TunnelPolicy, name: &ServiceName) -> Option<u16> {
    match policy.exposure(name).map(|exposure| &exposure.target) {
        Some(ExposureTarget::Loopback(port)) => Some(*port),
        _ => None,
    }
}

#[test]
fn exposures_are_opt_in_bounded_and_owner_only() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(state::initialize(&path)?);
    let exposures = load(&path)?.exposures;
    assert!(exposures.is_empty(), "{exposures:?}");
    let mut policy = TunnelPolicy::default();
    let ssh = ServiceName::new("ssh")?;
    policy.set(ssh.clone(), 22)?;
    save(&path, &policy)?;
    assert_eq!(loopback_port(&load(&path)?, &ssh), Some(22));
    policy.set(ssh.clone(), 0)?;
    save(&path, &policy)?;
    assert_eq!(loopback_port(&load(&path)?, &ssh), None);
    fs::set_permissions(path.join(FILE_NAME), fs::Permissions::from_mode(0o644))?;
    assert!(load(&path).is_err());
    assert!(save(&path, &policy).is_err());
    Ok(())
}

#[test]
fn names_and_limits_reject_ambiguous_or_unbounded_requests() -> Result<(), Box<dyn std::error::Error>> {
    let ssh = ServiceName::new("ssh")?;
    assert_eq!(decoded_name(encoded_name(&ssh))?, ssh);
    assert!(decoded_name([0; 16]).is_err());
    let mut ambiguous = encoded_name(&ssh);
    *ambiguous.last_mut().ok_or("name missing")? = b'x';
    assert!(decoded_name(ambiguous).is_err());
    let mut policy = TunnelPolicy::default();
    for index in 0..super::MAX_EXPOSURES {
        policy.set(ServiceName::new(format!("svc{index}"))?, 22)?;
    }
    assert!(policy.set(ServiceName::new("one-too-many")?, 22).is_err());
    policy.total = 129;
    assert!(policy.validate().is_err());
    Ok(())
}

#[test]
fn the_largest_permitted_policy_fits_its_file_bound() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(state::initialize(&path)?);
    let mut policy = TunnelPolicy::default();
    // Every path byte is a quote, which JSON escapes to two bytes.
    let longest = format!("/{}", "\"".repeat(super::unix_target::MAX_PATH_BYTES - 1));
    for index in 0..super::MAX_EXPOSURES {
        policy.upsert(Exposure {
            name: ServiceName::new(format!("service-name-{index:03}"))?,
            target: ExposureTarget::Unix(UnixTarget::new(longest.clone())?),
            identity_preamble: Some(PreambleVersion::V1),
            only: Some(members(MAX_ONLY_MEMBERS, 0)?),
        })?;
    }
    policy.mapped = (0..super::MAX_MAPPED)
        .map(|index| std::net::SocketAddr::from(([203, 0, 113, u8::try_from(index + 1).unwrap_or(1)], u16::MAX)))
        .collect();
    let encoded = serde_json::to_vec(&policy)?;
    assert!(encoded.len() <= super::MAX_BYTES, "{}", encoded.len());
    policy.mapped.clear();
    save(&path, &policy)?;
    assert_eq!(load(&path)?.exposures.len(), super::MAX_EXPOSURES);
    Ok(())
}

#[test]
fn every_permitted_tunnel_fits_the_transport_stream_budget_beside_sync_update_and_signing() {
    let streams = usize::try_from(crate::transport::MAX_BIDIRECTIONAL_STREAMS).unwrap_or(0);
    assert_eq!(streams, super::MAX_PER_PEER + 6);
}

/// A policy written before Unix targets and the preamble existed.
const LEGACY_POLICY: &str =
    r#"{"version":1,"per_peer":4,"total":16,"idle_seconds":7200,"exposures":[{"name":"ssh","port":22}],"mapped":[]}"#;

#[test]
fn a_legacy_policy_means_loopback_with_the_preamble_off_and_reserializes_unchanged()
-> Result<(), Box<dyn std::error::Error>> {
    let policy: TunnelPolicy = serde_json::from_str(LEGACY_POLICY)?;
    policy.validate()?;
    let ssh = ServiceName::new("ssh")?;
    assert_eq!(policy.exposure(&ssh), Some(&Exposure::loopback(ssh.clone(), 22)));
    assert_eq!(
        policy.exposure(&ssh).and_then(|exposure| exposure.identity_preamble),
        None
    );
    assert_eq!(serde_json::to_string(&policy)?, LEGACY_POLICY);
    Ok(())
}

#[test]
fn unix_and_preamble_exposures_round_trip_through_protected_state() -> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(state::initialize(&path)?);
    let exposure = Exposure {
        name: ServiceName::new("remap")?,
        target: ExposureTarget::Unix(UnixTarget::new("/Users/owner/Library/Remap/write.sock")?),
        identity_preamble: Some(PreambleVersion::V1),
        only: None,
    };
    let mut policy = TunnelPolicy::default();
    policy.upsert(exposure.clone())?;
    policy.upsert(Exposure {
        identity_preamble: Some(PreambleVersion::V1),
        ..Exposure::loopback(ServiceName::new("preview")?, 14331)
    })?;
    save(&path, &policy)?;
    let loaded = load(&path)?;
    assert_eq!(loaded, policy);
    let stored = std::fs::read_to_string(path.join(FILE_NAME))?;
    assert!(
        stored.contains(r#"{"name":"remap","unix":"/Users/owner/Library/Remap/write.sock","identity_preamble":"v1"}"#),
        "{stored}"
    );
    let summary = ExposureSummary::from(&exposure);
    assert_eq!(
        summary.unix_socket.as_deref(),
        Some("/Users/owner/Library/Remap/write.sock")
    );
    assert_eq!(summary.loopback_port, None);
    assert_eq!(summary.identity_preamble, Some(PreambleVersion::V1));
    Ok(())
}

#[test]
fn stored_exposures_need_exactly_one_valid_target() {
    for invalid in [
        r#"{"name":"ssh"}"#,
        r#"{"name":"ssh","port":0}"#,
        r#"{"name":"ssh","port":22,"unix":"/run/ssh.sock"}"#,
        r#"{"name":"ssh","unix":"relative.sock"}"#,
        r#"{"name":"ssh","unix":"/run/../ssh.sock"}"#,
        r#"{"name":"ssh","port":22,"identity_preamble":"v2"}"#,
        r#"{"name":"ssh","port":22,"caller":"forged"}"#,
    ] {
        assert!(serde_json::from_str::<Exposure>(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn unix_target_paths_are_absolute_normal_and_bounded() {
    for valid in [
        "/run/remap.sock",
        "/Users/owner/Library/Application Support/Rémap/w.sock",
    ] {
        assert!(UnixTarget::new(valid).is_ok(), "{valid}");
    }
    let overlong = format!("/{}", "a".repeat(super::unix_target::MAX_PATH_BYTES));
    for invalid in [
        "",
        "/",
        "remap.sock",
        "/run//remap.sock",
        "/run/./remap.sock",
        "/run/remap.sock/",
        "/run/re\nmap.sock",
        "/run/re\0map.sock",
        overlong.as_str(),
    ] {
        assert!(UnixTarget::new(invalid).is_err(), "{invalid:?}");
    }
}

#[test]
fn changing_a_preamble_or_target_ends_existing_grants_but_adding_does_not() -> Result<(), Box<dyn std::error::Error>> {
    let ssh = ServiceName::new("ssh")?;
    let mut policy = TunnelPolicy::default();
    let added = ExposureChange::Set(Exposure::loopback(ssh.clone(), 22));
    assert!(!added.ends_grant(&policy));
    added.apply(&mut policy)?;
    assert!(!ExposureChange::Set(Exposure::loopback(ssh.clone(), 22)).ends_grant(&policy));
    let with_preamble = ExposureChange::Set(Exposure {
        identity_preamble: Some(PreambleVersion::V1),
        ..Exposure::loopback(ssh.clone(), 22)
    });
    assert!(with_preamble.ends_grant(&policy));
    assert!(ExposureChange::Set(Exposure::loopback(ssh.clone(), 2222)).ends_grant(&policy));
    assert!(ExposureChange::Remove(ssh).ends_grant(&policy));
    assert!(!ExposureChange::Remove(ServiceName::new("absent")?).ends_grant(&policy));
    Ok(())
}

#[test]
fn a_unix_target_is_refused_when_other_users_could_substitute_it() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;
    let temporary = crate::storage::test_tempdir()?;
    let directory = temporary.path().join("sockets");
    std::fs::create_dir(&directory)?;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
    let socket = directory.join("remap.sock");
    let target = UnixTarget::new(socket.to_str().ok_or("non-UTF8 test path")?)?;
    // A socket its server has not created yet may be configured.
    target.check_configurable()?;
    let _listener = std::os::unix::net::UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o755))?;
    target.check_configurable()?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o777))?;
    assert!(target.check_configurable().is_err());
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o755))?;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o777))?;
    assert!(target.check_configurable().is_err());
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
    let regular = directory.join("regular");
    std::fs::write(&regular, b"")?;
    assert!(
        UnixTarget::new(regular.to_str().ok_or("non-UTF8 test path")?)?
            .check_configurable()
            .is_err()
    );
    let link = directory.join("link.sock");
    std::os::unix::fs::symlink(&socket, &link)?;
    assert!(
        UnixTarget::new(link.to_str().ok_or("non-UTF8 test path")?)?
            .check_configurable()
            .is_err()
    );
    let missing_parent = directory.join("absent").join("remap.sock");
    assert!(
        UnixTarget::new(missing_parent.to_str().ok_or("non-UTF8 test path")?)?
            .check_configurable()
            .is_err()
    );
    Ok(())
}

#[test]
fn a_unix_target_connects_only_after_its_checks_pass() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;
    let temporary = crate::storage::test_tempdir()?;
    let socket = temporary.path().join("remap.sock");
    let target = UnixTarget::new(socket.to_str().ok_or("non-UTF8 test path")?)?;
    crate::transport::build_runtime()?.block_on(async {
        assert!(
            target.connect().await.is_err(),
            "connected to a socket that does not exist"
        );
        let listener = tokio::net::UnixListener::bind(&socket)?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o777))?;
        assert!(target.connect().await.is_err(), "connected to a world-writable socket");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o700))?;
        let _client = target.connect().await?;
        let _server = listener.accept().await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

/// `count` distinct member IDs, starting from byte `first`.
fn members(count: usize, first: u8) -> Result<OnlyMembers, Box<dyn std::error::Error>> {
    let ids = (0..count)
        .map(|index| u8::try_from(index).map(|index| crate::ids::NodeId::from_bytes([first.wrapping_add(index); 32])))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(OnlyMembers::new(ids)?)
}

#[test]
fn a_limit_is_saved_as_full_node_ids_and_its_absence_leaves_the_saved_form_unchanged()
-> Result<(), Box<dyn std::error::Error>> {
    let temporary = crate::storage::test_tempdir()?;
    let path = temporary.path().join("state");
    drop(state::initialize(&path)?);
    let plain = Exposure::loopback(ServiceName::new("ssh")?, 22);
    assert_eq!(serde_json::to_string(&plain)?, r#"{"name":"ssh","port":22}"#);
    let limited = Exposure {
        only: Some(members(2, 1)?),
        ..Exposure::loopback(ServiceName::new("web")?, 8080)
    };
    let mut policy = TunnelPolicy::default();
    policy.upsert(plain)?;
    policy.upsert(limited.clone())?;
    save(&path, &policy)?;
    assert_eq!(load(&path)?, policy);
    let stored = fs::read_to_string(path.join(FILE_NAME))?;
    let (one, two) = ("01".repeat(32), "02".repeat(32));
    assert!(stored.contains(r#"{"name":"ssh","port":22}"#), "{stored}");
    assert!(
        stored.contains(&format!(r#"{{"name":"web","port":8080,"only":["{one}","{two}"]}}"#)),
        "{stored}"
    );
    assert!(limited.admits(&crate::ids::NodeId::from_bytes([1; 32])));
    assert!(!limited.admits(&crate::ids::NodeId::from_bytes([3; 32])));
    assert_eq!(ExposureSummary::from(&limited).only, limited.only);
    Ok(())
}

#[test]
fn an_empty_or_oversized_limit_never_loads_as_every_member() -> Result<(), Box<dyn std::error::Error>> {
    let id = "ab".repeat(32);
    let many = (0..=MAX_ONLY_MEMBERS)
        .map(|index| format!(r#""{index:02x}{}""#, "00".repeat(31)))
        .collect::<Vec<_>>()
        .join(",");
    for invalid in [
        r#"{"name":"ssh","port":22,"only":[]}"#.to_owned(),
        r#"{"name":"ssh","port":22,"only":null}"#.to_owned(),
        r#"{"name":"ssh","port":22,"only":["ab"]}"#.to_owned(),
        format!(r#"{{"name":"ssh","port":22,"only":"{id}"}}"#),
        format!(r#"{{"name":"ssh","port":22,"only":[{many}]}}"#),
    ] {
        assert!(serde_json::from_str::<Exposure>(&invalid).is_err(), "{invalid}");
    }
    assert!(OnlyMembers::new(Vec::new()).is_err());
    assert_eq!(members(3, 9)?.members().len(), 3);
    // A repeated member counts once.
    let id = crate::ids::NodeId::from_bytes([5; 32]);
    assert_eq!(OnlyMembers::new(vec![id, id])?.members(), &[id]);
    Ok(())
}

#[test]
fn only_an_explicit_opening_lifts_a_limit_and_any_change_to_it_ends_open_tunnels()
-> Result<(), Box<dyn std::error::Error>> {
    let name = ServiceName::new("web")?;
    let limited = Exposure {
        only: Some(members(1, 1)?),
        ..Exposure::loopback(name.clone(), 8080)
    };
    let mut policy = TunnelPolicy::default();
    ExposureChange::Set(limited.clone()).apply(&mut policy)?;
    let plain = Exposure::loopback(name.clone(), 8080);
    assert_eq!(ExposureChange::Set(plain.clone()).apply(&mut policy), Err(LIMIT_KEPT));
    assert_eq!(policy.exposure(&name), Some(&limited));
    let widened = Exposure {
        only: Some(members(2, 1)?),
        ..limited.clone()
    };
    assert!(ExposureChange::Set(widened.clone()).ends_grant(&policy));
    assert!(!ExposureChange::Set(limited.clone()).ends_grant(&policy));
    ExposureChange::Set(widened).apply(&mut policy)?;
    assert!(ExposureChange::Open(plain.clone()).ends_grant(&policy));
    assert!(ExposureChange::Open(limited).apply(&mut policy).is_err());
    ExposureChange::Open(plain.clone()).apply(&mut policy)?;
    assert_eq!(policy.exposure(&name), Some(&plain));
    // Removed, the name can be exposed again in any form.
    ExposureChange::Remove(name.clone()).apply(&mut policy)?;
    assert_eq!(policy.exposure(&name), None);
    Ok(())
}
