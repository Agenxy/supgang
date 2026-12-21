//! The owner's switch for members' signing and key requests, over real
//! sessions on the simulated network and driven through the command line.

use std::os::unix::fs::PermissionsExt as _;

use super::{
    member_block::{field, succeeds, supgang},
    sim_harness::{Computer, Error, eventually, wait_connected},
    trio::{BYSTANDER, OWNER, PAIRING, SUBJECT, connected_trio, node},
};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// The newest entry of a computer's vault agent audit.
pub(super) fn last_record(computer: &Computer) -> Result<serde_json::Value, Error> {
    let log = std::fs::read_to_string(computer.path.join("vault-agent-audit-0000.log"))?;
    Ok(serde_json::from_str(log.lines().last().ok_or("the audit is empty")?)?)
}

/// Runs `arguments` at `asking` and requires the switch's refusal there and
/// its record at `refusing`.
fn refused_and_recorded(
    (asking, asker): (&Computer, &str),
    refusing: &Computer,
    arguments: &[&str],
    expected: [&str; 3],
) -> Result<(), Error> {
    // After a restart the asking member may first use the ended session, which
    // fails without a code. No attempt may ever succeed.
    let value = eventually(PAIRING, || {
        let (ok, value) = supgang(asking, arguments)?;
        assert!(!ok, "{arguments:?}: {value}");
        Ok(value.get("code").is_some().then_some(value))
    })?
    .ok_or("the request was never answered")?;
    assert_eq!(field(&value, "/code"), "remote_signing_off", "{arguments:?}: {value}");
    assert!(
        field(&value, "/error").to_string().contains("turned off signing"),
        "{value}"
    );
    let record = last_record(refusing)?;
    let [purpose, context, fingerprint] = expected;
    for (name, expected) in [
        ("/action", "denied"),
        ("/requester", asker),
        ("/purpose", purpose),
        ("/context", context),
        ("/fingerprint", fingerprint),
    ] {
        assert_eq!(field(&record, name), expected, "{record}");
    }
    Ok(())
}

#[test]
fn the_switch_refuses_each_kind_of_request_at_once_and_survives_restart() -> Result<(), Error> {
    let mut fleet = connected_trio(0x019a)?;
    wait_connected(&fleet, SUBJECT, BYSTANDER, PAIRING)?.ok_or("the members never connected")?;
    let owner = node(&fleet, OWNER)?.to_string();
    let subject = node(&fleet, SUBJECT)?.to_string();
    let other = node(&fleet, BYSTANDER)?.to_string();
    let keygen = |name| {
        [
            "vault",
            "keygen",
            "--remote",
            &owner,
            "--signing",
            "ed25519",
            "--context",
            "build.stage",
            name,
        ]
    };
    let ssh = |name| ["vault", "keygen", "--remote", &subject, "--ssh", "ed25519", name];

    // By default a member may ask for all three.
    let created = succeeds(fleet.computer(SUBJECT)?, &keygen("build"))?;
    let pin = field(&created, "/fingerprint");
    let pin = pin.as_str().ok_or("no fingerprint")?;
    let sign = [
        "sign",
        "build",
        "--remote",
        &owner,
        "--key-pin",
        pin,
        "--context",
        "build.stage",
        "--sha256",
        DIGEST,
    ];
    succeeds(fleet.computer(SUBJECT)?, &sign)?;
    succeeds(fleet.computer(BYSTANDER)?, &ssh("login"))?;

    for index in [OWNER, SUBJECT] {
        let saved = succeeds(fleet.computer(index)?, &["config", "set", "--remote-signing", "off"])?;
        assert_eq!(field(&saved, "/remote_signing"), "off");
        assert_eq!(field(&saved, "/remote_signing_applies"), "now");
        let status = succeeds(fleet.computer(index)?, &["status"])?;
        assert_eq!(field(&status, "/remote_signing"), "off");
    }
    for restarted in [false, true] {
        if restarted {
            for index in [OWNER, SUBJECT] {
                fleet.stop(index)?;
                fleet.start(index)?;
            }
            wait_connected(&fleet, SUBJECT, OWNER, PAIRING)?.ok_or("no session after the restart")?;
            wait_connected(&fleet, BYSTANDER, SUBJECT, PAIRING)?.ok_or("no session after the restart")?;
        }
        let (at_owner, at_subject) = (fleet.computer(OWNER)?, fleet.computer(SUBJECT)?);
        let asking = (at_subject, subject.as_str());
        refused_and_recorded(asking, at_owner, &sign, ["build", "build.stage", pin])?;
        refused_and_recorded(
            asking,
            at_owner,
            &keygen("another"),
            ["another", "keygen.signing", "unknown"],
        )?;
        refused_and_recorded(
            (fleet.computer(BYSTANDER)?, &other),
            at_subject,
            &ssh("another"),
            ["another", "keygen.ssh", "unknown"],
        )?;
    }

    succeeds(fleet.computer(OWNER)?, &["config", "set", "--remote-signing", "on"])?;
    succeeds(fleet.computer(SUBJECT)?, &sign)?;
    Ok(())
}

/// The harness starts services below the command line, so this also covers a
/// service started by any other route.
#[test]
fn a_service_with_unreadable_settings_does_not_start_and_says_how_to_recover() -> Result<(), Error> {
    let mut fleet = connected_trio(0x019b)?;
    fleet.stop(OWNER)?;
    let at_owner = fleet.computer(OWNER)?;
    let file = at_owner.path.join(crate::settings::SETTINGS_FILE_NAME);
    std::fs::write(&file, b"version = 1\n[signing]\nremote = \"maybe\"\n")?;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
    let explains = |message: &str| {
        message.contains(crate::settings::SETTINGS_FILE_NAME) && message.contains("move it away to return")
    };

    let (ok, value) = supgang(at_owner, &["config"])?;
    assert!(!ok && explains(&field(&value, "/error").to_string()), "{value}");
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
    let refused = crate::cli_service::run(&at_owner.path, options, &mut output);
    assert!(refused.as_ref().is_err_and(|message| explains(message)), "{refused:?}");
    assert_eq!(output, b"", "the service reported that it was ready");
    // The harness reports readiness before the service loop runs.
    let stopped = match fleet.start(OWNER) {
        Ok(()) => fleet.stop(OWNER).err().ok_or("the service ran")?,
        Err(refused) => refused,
    };
    assert!(explains(&stopped.to_string()), "{stopped}");
    Ok(())
}
