//! Lost files of the owner's limits, on production services over the simulated
//! network and driven through the command line.

use super::{
    member_block::{field, stop_with_profile, succeeds, supgang},
    remote_signing::last_record,
    sim_harness::{Error, Fleet, eventually, wait_connected},
    trio::{BYSTANDER, OWNER, PAIRING, SUBJECT, connected_trio, node},
};
use crate::{member_block, settings};

const FORGET: &str = "--forget-lost-limits";
const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Requires that no service runs on this state, whichever way it is started.
fn does_not_start(fleet: &mut Fleet, file: &str) -> Result<(), Error> {
    let explains = |message: &str| message.contains(file) && message.contains(FORGET);
    let options = crate::cli_service::RunOptions {
        endpoints: None,
        port: 1,
        retry_seconds: 60,
        record_hours: 1,
        router_mapping: false,
        anchor_mode: false,
        json: true,
    };
    let mut output = Vec::new();
    let path = fleet.computer(OWNER)?.path.clone();
    let refused = crate::cli_service::run(&path, options, &mut output);
    assert!(refused.as_ref().is_err_and(|message| explains(message)), "{refused:?}");
    assert_eq!(output, b"", "the service reported that it was ready");
    let installed = crate::platform_service::validate_state(&path);
    assert!(
        installed.as_ref().is_err_and(|error| explains(&error.to_string())),
        "{installed:?}"
    );
    // The harness reports readiness before the service loop runs.
    let stopped = match fleet.start(OWNER) {
        Ok(()) => fleet.stop(OWNER).err().ok_or("the service ran")?,
        Err(refused) => refused,
    };
    assert!(explains(&stopped.to_string()), "{stopped}");
    Ok(())
}

#[test]
fn a_block_list_lost_while_stopped_is_never_an_empty_one() -> Result<(), Error> {
    let mut fleet = connected_trio(0x019d)?;
    let (subject, other) = (node(&fleet, SUBJECT)?.to_string(), node(&fleet, BYSTANDER)?.to_string());
    succeeds(fleet.computer(OWNER)?, &["block", &subject])?;
    stop_with_profile(&mut fleet)?;
    let file = fleet.computer(OWNER)?.path.join(member_block::FILE_NAME);
    std::fs::remove_file(&file)?;
    for command in [
        &["status"][..],
        &["peers"],
        &["blocked"],
        &["block", &other],
        &["unblock", &subject],
    ] {
        let (ok, value) = supgang(fleet.computer(OWNER)?, command)?;
        let message = field(&value, "/error").to_string();
        assert!(!ok && message.contains(member_block::FILE_NAME), "{command:?}: {value}");
    }
    assert!(!file.exists());
    does_not_start(&mut fleet, member_block::FILE_NAME)?;

    let forgotten = succeeds(fleet.computer(OWNER)?, &["block", &other, FORGET])?;
    assert!(
        field(&forgotten, "/lost_limits")
            .to_string()
            .contains("every earlier block is forgotten"),
        "{forgotten}"
    );
    let (again, value) = supgang(fleet.computer(OWNER)?, &["block", &other, FORGET])?;
    assert!(!again, "{value}");
    fleet.start(OWNER)?;
    wait_connected(&fleet, OWNER, SUBJECT, PAIRING)?.ok_or("the forgotten block still held")?;
    assert_eq!(
        field(&succeeds(fleet.computer(OWNER)?, &["blocked"])?, "/members/0/node_id"),
        other.as_str()
    );
    Ok(())
}

#[test]
fn a_block_list_lost_while_running_stays_in_force_and_is_reported() -> Result<(), Error> {
    let mut fleet = connected_trio(0x019e)?;
    let (subject, other) = (node(&fleet, SUBJECT)?.to_string(), node(&fleet, BYSTANDER)?.to_string());
    let at_owner = fleet.computer(OWNER)?;
    succeeds(at_owner, &["block", &subject])?;
    let file = at_owner.path.join(member_block::FILE_NAME);
    std::fs::remove_file(&file)?;

    let listed = succeeds(at_owner, &["blocked"])?;
    assert_eq!(field(&listed, "/members/0/node_id"), subject.as_str());
    let problem = |value: &serde_json::Value, pointer| field(value, pointer).to_string();
    assert!(problem(&listed, "/saved_list_problem").contains(member_block::FILE_NAME));
    let status = succeeds(at_owner, &["status"])?;
    assert!(problem(&status, "/limit_problems/0").contains(member_block::FILE_NAME));
    // A new block holds at once; none of these brings back a shorter list.
    for command in [
        &["block", &other][..],
        &["block", &subject],
        &["unblock", &subject],
        &["unblock", &other],
    ] {
        let (ok, value) = supgang(at_owner, command)?;
        assert!(
            !ok && problem(&value, "/error").contains("Do not stop Supgang first"),
            "{command:?}: {value}"
        );
        assert!(!file.exists());
    }
    let saved = succeeds(at_owner, &["block", &other, FORGET])?;
    assert!(problem(&saved, "/lost_limits").contains("no block was lost"), "{saved}");
    assert_eq!(member_block::load(&at_owner.path)?.entries().len(), 2);
    let status = succeeds(at_owner, &["status"])?;
    assert_eq!(field(&status, "/limit_problems"), serde_json::json!([]));
    fleet.stop(OWNER)?;
    fleet.start(OWNER)?;
    assert_eq!(
        field(&succeeds(fleet.computer(OWNER)?, &["status"])?, "/blocked_members")
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    Ok(())
}

/// Requires each kind of request to be refused by the switch at both members,
/// and recorded there.
fn every_request_is_refused(fleet: &Fleet) -> Result<(), Error> {
    let (owner, subject) = (node(fleet, OWNER)?.to_string(), node(fleet, SUBJECT)?.to_string());
    let sign = [
        "sign",
        "build",
        "--remote",
        &owner,
        "--key-pin",
        DIGEST,
        "--context",
        "build.stage",
        "--sha256",
        DIGEST,
    ];
    let keygen = [
        "vault",
        "keygen",
        "--remote",
        &owner,
        "--signing",
        "ed25519",
        "--context",
        "build.stage",
        "build",
    ];
    let ssh = ["vault", "keygen", "--remote", &subject, "--ssh", "ed25519", "login"];
    for (asking, refusing, arguments, context) in [
        (SUBJECT, OWNER, &sign[..], "build.stage"),
        (SUBJECT, OWNER, &keygen, "keygen.signing"),
        (BYSTANDER, SUBJECT, &ssh, "keygen.ssh"),
    ] {
        let value = eventually(PAIRING, || {
            let (ok, value) = supgang(fleet.computer(asking)?, arguments)?;
            assert!(!ok, "{arguments:?}: {value}");
            Ok(value.get("code").is_some().then_some(value))
        })?
        .ok_or("the request was never answered")?;
        assert_eq!(field(&value, "/code"), "remote_signing_off", "{value}");
        assert_eq!(field(&last_record(fleet.computer(refusing)?)?, "/context"), context);
    }
    Ok(())
}

#[test]
fn settings_lost_while_running_refuse_every_request_and_the_next_start() -> Result<(), Error> {
    let mut fleet = connected_trio(0x019f)?;
    wait_connected(&fleet, SUBJECT, BYSTANDER, PAIRING)?.ok_or("the members never connected")?;
    let off = ["config", "set", "--remote-signing", "off"];
    for index in [OWNER, SUBJECT] {
        succeeds(fleet.computer(index)?, &off)?;
        std::fs::remove_file(fleet.computer(index)?.path.join(settings::SETTINGS_FILE_NAME))?;
    }
    every_request_is_refused(&fleet)?;
    let at_owner = fleet.computer(OWNER)?;
    let status = succeeds(at_owner, &["status"])?;
    assert_eq!(field(&status, "/remote_signing"), "unreadable");
    assert!(
        field(&status, "/limit_problems/0")
            .to_string()
            .contains(settings::SETTINGS_FILE_NAME)
    );
    let on = ["config", "set", "--remote-signing", "on"];
    for command in [&["config"][..], &on, &["config", "set", "--address-history", "32"]] {
        let (ok, value) = supgang(at_owner, command)?;
        let message = field(&value, "/error").to_string();
        assert!(
            !ok && message.contains(settings::SETTINGS_FILE_NAME),
            "{command:?}: {value}"
        );
    }
    stop_with_profile(&mut fleet)?;
    let status = succeeds(fleet.computer(OWNER)?, &["status"])?;
    assert_eq!(field(&status, "/remote_signing"), "unreadable");
    does_not_start(&mut fleet, settings::SETTINGS_FILE_NAME)?;

    let at_owner = fleet.computer(OWNER)?;
    let fresh = succeeds(at_owner, &["config", "set", "--remote-signing", "off", FORGET])?;
    assert_eq!(field(&fresh, "/remote_signing"), "off");
    assert!(
        field(&fresh, "/lost_limits")
            .to_string()
            .contains("every earlier choice in them is forgotten"),
        "{fresh}"
    );
    fleet.start(OWNER)?;
    // Turned off properly, the limit leaves nothing that a start would miss.
    succeeds(fleet.computer(OWNER)?, &on)?;
    fleet.stop(OWNER)?;
    std::fs::remove_file(fleet.computer(OWNER)?.path.join(settings::SETTINGS_FILE_NAME))?;
    fleet.start(OWNER)?;
    assert_eq!(
        field(&succeeds(fleet.computer(OWNER)?, &["status"])?, "/remote_signing"),
        "on"
    );
    Ok(())
}
