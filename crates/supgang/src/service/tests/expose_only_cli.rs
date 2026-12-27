//! `supgang expose --only` as the owner runs it: selectors resolved once to
//! full node IDs, against saved state and against a running service.

use std::{process::ExitCode, sync::Arc};

use super::sim_harness::{Error, Fleet, request};
use crate::{
    control::{self, ControlReply, ControlRequest},
    ids::NodeId,
    simnet::{Network, SiteSpec, V4Access},
    tunnel_policy::{self, LIMIT_KEPT},
};

/// A hive of three, none of its services started, with the owner's profile
/// that `supgang init` writes.
fn hive(seed: u64) -> Result<Fleet, Error> {
    let network = Network::new(seed);
    let site = network.add_site(SiteSpec {
        v4: Some(V4Access::Public {
            first: std::net::Ipv4Addr::new(203, 0, 113, 10),
        }),
        v6: None,
    })?;
    let hosts = [
        network.add_host(Some(site))?,
        network.add_host(Some(site))?,
        network.add_host(Some(site))?,
    ];
    let fleet = Fleet::pair(Arc::clone(&network), &hosts)?;
    let owner = fleet.computer(0)?;
    crate::profile::load_or_create(&owner.path, owner.node)?;
    Ok(fleet)
}

/// Runs one command against the owner's state; returns success, standard
/// output and standard error.
fn supgang(fleet: &Fleet, arguments: &[&str]) -> Result<(bool, String, String), Error> {
    let path = fleet
        .computer(0)?
        .path
        .to_str()
        .ok_or("non-UTF8 test state")?
        .to_owned();
    let mut all = vec!["supgang", "--state-dir", &path];
    all.extend_from_slice(arguments);
    let (mut output, mut error) = (Vec::new(), Vec::new());
    let code = crate::cli::run(all, &mut output, &mut error);
    Ok((
        code == ExitCode::SUCCESS,
        String::from_utf8(output)?,
        String::from_utf8(error)?,
    ))
}

fn saved_limit(fleet: &Fleet, name: &str) -> Result<Option<Vec<NodeId>>, Error> {
    let policy = tunnel_policy::load(&fleet.computer(0)?.path)?;
    let exposure = policy
        .exposures
        .iter()
        .find(|exposure| exposure.name.as_str() == name)
        .ok_or("not exposed")?;
    Ok(exposure.only.as_ref().map(|only| only.members().to_vec()))
}

#[test]
fn only_resolves_selectors_once_and_a_plain_expose_cannot_widen_a_limit() -> Result<(), Error> {
    let fleet = hive(0x0195)?;
    let (subject, bystander) = (fleet.computer(1)?.node, fleet.computer(2)?.node);
    // A peer's short fingerprint: the first 8 hex digits of its node ID.
    let fingerprint = subject.to_string().chars().take(8).collect::<String>();

    // A fingerprint is saved as the full node ID.
    let (ok, output, error) = supgang(&fleet, &["--json", "expose", "web", "8080", "--only", &fingerprint])?;
    assert!(ok, "{output}{error}");
    let reply: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(reply.get("only"), Some(&serde_json::json!([subject.to_string()])));
    assert_eq!(saved_limit(&fleet, "web")?, Some(vec![subject]));

    // Forgetting `--only` is refused, and the limit stays.
    let (ok, output, error) = supgang(&fleet, &["expose", "web", "8080"])?;
    assert!(
        !ok && format!("{output}{error}").contains(LIMIT_KEPT),
        "{output}{error}"
    );
    let (ok, ..) = supgang(&fleet, &["expose", "web", "8080", "--identity-preamble", "v1"])?;
    assert!(!ok);
    assert_eq!(saved_limit(&fleet, "web")?, Some(vec![subject]));

    // Unknown and ambiguous selectors fail the whole command. Every
    // simulated computer has the same device name.
    for selector in ["no-such-member", "Simulated"] {
        let (ok, output, error) = supgang(
            &fleet,
            &[
                "expose",
                "web",
                "8080",
                "--only",
                &bystander.to_string(),
                "--only",
                selector,
            ],
        )?;
        assert!(!ok && format!("{output}{error}").contains("--only"), "{output}{error}");
    }
    assert_eq!(saved_limit(&fleet, "web")?, Some(vec![subject]));
    let (ok, ..) = supgang(&fleet, &["expose", "web", "8080", "--only", "x", "--everyone"])?;
    assert!(!ok, "--only and --everyone together");

    // The list is shown, then lifted only on request.
    let (ok, output, _) = supgang(&fleet, &["exposures"])?;
    assert!(ok && output.contains(&subject.to_string()), "{output}");
    let (ok, output, _) = supgang(&fleet, &["--json", "exposures"])?;
    let listed: serde_json::Value = serde_json::from_str(&output)?;
    assert!(ok);
    assert_eq!(
        listed.pointer("/exposures/0/only"),
        Some(&serde_json::json!([subject.to_string()]))
    );
    let (ok, output, error) = supgang(&fleet, &["expose", "web", "8080", "--everyone"])?;
    assert!(ok, "{output}{error}");
    assert_eq!(saved_limit(&fleet, "web")?, None);
    Ok(())
}

#[test]
fn a_running_service_refuses_revoked_members_and_reports_the_limit() -> Result<(), Error> {
    let mut fleet = hive(0x0196)?;
    let (subject, bystander) = (fleet.computer(1)?.node, fleet.computer(2)?.node);
    fleet.start(0)?;
    let (ok, output, error) = supgang(&fleet, &["expose", "web", "8080", "--only", &subject.to_string()])?;
    assert!(ok, "{output}{error}");
    assert!(output.contains("only to 1 named member"), "{output}");
    let (ok, output, _) = supgang(&fleet, &["status"])?;
    assert!(ok && output.contains("Limited to named members: web"), "{output}");
    let (ok, output, _) = supgang(&fleet, &["--json", "status"])?;
    let status: serde_json::Value = serde_json::from_str(&output)?;
    assert!(ok);
    assert_eq!(status.get("limited_exposures"), Some(&serde_json::json!(["web"])));

    let revoked = control::request(&fleet.computer(0)?.path, ControlRequest::Revoke(bystander))?;
    assert!(matches!(revoked, Some(ControlReply::Revoked { .. })), "{revoked:?}");
    let (ok, output, error) = supgang(&fleet, &["expose", "web", "8080", "--only", &bystander.to_string()])?;
    assert!(!ok && format!("{output}{error}").contains("revoked"), "{output}{error}");
    // The service refuses a revoked member however the request reaches it.
    let mut exposure = tunnel_policy::Exposure::loopback(crate::record::ServiceName::new("web")?, 8080);
    exposure.only = Some(tunnel_policy::OnlyMembers::new(vec![bystander])?);
    let reply = request(
        &fleet.computer(0)?.path,
        ControlRequest::ExposeAccess { exposure, open: false },
    )?;
    assert!(matches!(reply, Some(ControlReply::Error { .. })), "{reply:?}");
    fleet.stop(0)?;
    assert_eq!(saved_limit(&fleet, "web")?, Some(vec![subject]));
    Ok(())
}
