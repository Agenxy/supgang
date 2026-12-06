use std::{fs, os::unix::fs::PermissionsExt};

use super::{FILE_NAME, TunnelPolicy, decoded_name, encoded_name, load, save};
use crate::{record::ServiceName, state};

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
    assert_eq!(load(&path)?.port(&ssh), Some(22));
    policy.set(ssh.clone(), 0)?;
    save(&path, &policy)?;
    assert_eq!(load(&path)?.port(&ssh), None);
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
    for index in 0..super::MAX_EXPOSURES {
        policy.set(ServiceName::new(format!("service-name-{index:03}"))?, u16::MAX)?;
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
