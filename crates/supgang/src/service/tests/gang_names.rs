//! Two-node simulated-network test: a root-assigned gang name reaches another
//! member over authenticated sessions and routes there.

use std::{net::Ipv4Addr, time::Duration};

use super::{
    sim_harness::{Error, Fleet, eventually, wait_connected},
    trio::recent_connections,
};
use crate::{
    cli,
    simnet::{Network, SiteSpec, V4Access},
    state,
};

const PAIRING: Duration = Duration::from_secs(30);
const PROPAGATION: Duration = Duration::from_secs(20);

fn run_cli(state_dir: &std::path::Path, args: &[&str]) -> Result<(bool, serde_json::Value), Error> {
    let state_text = state_dir.to_str().ok_or("non-UTF8 test state path")?;
    let mut full = vec!["supgang", "--state-dir", state_text, "--json"];
    full.extend_from_slice(args);
    let mut output = Vec::new();
    let mut error = Vec::new();
    let code = cli::run(full, &mut output, &mut error);
    let body = if output.is_empty() { &error } else { &output };
    Ok((code == std::process::ExitCode::SUCCESS, serde_json::from_slice(body)?))
}

/// The single gang name `gang-names` lists while it has the wanted status.
///
/// `gang-names` is answered from the running service's control snapshot,
/// which the loop republishes before it next waits; it can trail the journal
/// by one loop turn, so callers poll it rather than assert it once.
fn listed_with_status(path: &std::path::Path, status: &str) -> Result<Option<serde_json::Value>, Error> {
    let (ok, listed) = run_cli(path, &["gang-names"])?;
    if !ok {
        return Err(format!("gang-names failed: {listed}").into());
    }
    let matches = listed.pointer("/names/0/status") == Some(&serde_json::json!(status))
        && listed
            .pointer("/names")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len)
            == Some(1);
    Ok(matches.then_some(listed))
}

fn member_serial(path: &std::path::Path) -> Result<Option<u64>, Error> {
    Ok(state::open_read_only(path)?
        .gang_names()
        .map(|signed| signed.map.serial))
}

#[test]
fn a_root_assigned_gang_name_reaches_another_member_and_routes_there() -> Result<(), Error> {
    let network = Network::new(14);
    let lan = network.add_site(SiteSpec {
        v4: Some(V4Access::Public {
            first: Ipv4Addr::new(198, 51, 100, 10),
        }),
        v6: None,
    })?;
    let first = network.add_host(Some(lan))?;
    let second = network.add_host(Some(lan))?;
    let mut fleet = Fleet::pair(network, &[first, second])?;
    fleet.start_all()?;
    wait_connected(&fleet, 0, 1, PAIRING)?.ok_or("members never connected")?;
    let founder = fleet.computer(0)?;
    let member = fleet.computer(1)?;
    let founder_id = founder.node.to_string();

    // Only the root holder can assign a name.
    let (refused, _) = run_cli(&member.path, &["gang-name", "set", "rogue", &member.node.to_string()])?;
    assert!(!refused, "a member without root authority assigned a gang name");

    let (ok, set) = run_cli(&founder.path, &["gang-name", "set", "Basement", &founder_id])?;
    assert!(ok, "{set}");
    assert_eq!(set.get("name"), Some(&serde_json::json!("basement")));
    assert_eq!(set.get("changed"), Some(&serde_json::json!(true)));
    eventually(PROPAGATION, || {
        Ok(member_serial(&member.path)?.filter(|serial| *serial == 1))
    })?
    .ok_or("the gang name never reached the other member")?;

    let (ok, resolved) = run_cli(&member.path, &["resolve", "basement"])?;
    assert!(ok, "{resolved}");
    assert_eq!(resolved.get("node_id"), Some(&serde_json::json!(founder_id)));
    assert_eq!(resolved.get("gang_name"), Some(&serde_json::json!("basement")));
    let (ok, peers) = run_cli(&member.path, &["peers"])?;
    assert!(ok, "{peers}");
    assert_eq!(
        peers.get("schema"),
        Some(&serde_json::json!(crate::cli_peer::PEERS_SCHEMA))
    );
    assert_eq!(
        peers.pointer("/peers/0/gang_name"),
        Some(&serde_json::json!("basement"))
    );
    let listed = eventually(PROPAGATION, || listed_with_status(&member.path, "bound"))?
        .ok_or("the running service never listed the gang name as bound")?;
    assert_eq!(listed.pointer("/names/0/name"), Some(&serde_json::json!("basement")));
    assert_eq!(listed.pointer("/names/0/node_id"), Some(&serde_json::json!(founder_id)));
    assert_eq!(listed.get("serial"), Some(&serde_json::json!(1)));

    let (ok, removed) = run_cli(&founder.path, &["gang-name", "remove", "basement"])?;
    assert!(ok, "{removed}");
    eventually(PROPAGATION, || {
        Ok(member_serial(&member.path)?.filter(|serial| *serial == 2))
    })?
    .ok_or_else(|| {
        format!(
            "the removal never reached the other member; founder {:?}; member {:?}",
            recent_connections(founder),
            recent_connections(member)
        )
    })?;
    let listed = eventually(PROPAGATION, || listed_with_status(&member.path, "removed"))?
        .ok_or("the running service never listed the gang name as removed")?;
    assert_eq!(listed.pointer("/names/0/node_id"), Some(&serde_json::Value::Null));
    let (ok, refused) = run_cli(&member.path, &["resolve", "basement"])?;
    assert!(!ok, "a removed gang name still routed: {refused}");
    drop(fleet);
    Ok(())
}
