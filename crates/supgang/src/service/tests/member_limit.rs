//! A key limited to fewer members, over real sessions on the simulated network
//! and with the owner's remote-signing switch on.

use super::{
    member_block::{field, succeeds, supgang},
    remote_signing::last_record,
    sim_harness::{Computer, Error, eventually, wait_connected},
    trio::{BYSTANDER, OWNER, PAIRING, SUBJECT, connected_trio, node},
};
use crate::{control, vault};

const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Requires a refusal by the key's own policy: the caller sees neither the
/// switch's code nor its words, and the owner's log names the key.
fn refused_by_policy(
    (asking, asker): (&Computer, &str),
    owner: &Computer,
    arguments: &[&str],
    pin: &str,
) -> Result<(), Error> {
    let value = eventually(PAIRING, || {
        let (ok, value) = supgang(asking, arguments)?;
        assert!(!ok, "{value}");
        // An ended session may still be in use right after a restart.
        Ok((field(&value, "/error") == control::SIGNATURE_REFUSED).then_some(value))
    })?
    .ok_or("the key's policy never answered")?;
    assert_eq!(value.get("code"), None, "{value}");
    let record = last_record(owner)?;
    for (name, expected) in [
        ("/action", "denied"),
        ("/requester", asker),
        ("/purpose", "build"),
        ("/fingerprint", pin),
    ] {
        assert_eq!(field(&record, name), expected, "{record}");
    }
    let config = succeeds(owner, &["config"])?;
    assert_eq!(field(&config, "/remote_signing"), "on");
    Ok(())
}

#[test]
fn a_key_limited_to_this_computer_signs_here_and_refuses_members_across_a_restart() -> Result<(), Error> {
    let mut fleet = connected_trio(0x019c)?;
    let owner = node(&fleet, OWNER)?.to_string();
    let subject = node(&fleet, SUBJECT)?.to_string();
    let other = node(&fleet, BYSTANDER)?.to_string();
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
    let created = succeeds(fleet.computer(SUBJECT)?, &keygen)?;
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
    let limit = |members: &[&str]| {
        let mut arguments = vec!["vault", "limit-members", "build", "--expect-fingerprint", pin];
        for member in members {
            arguments.extend(["--member", member]);
        }
        arguments.push("--accept-permanent-limit");
        supgang(fleet.computer(OWNER)?, &arguments)
    };
    succeeds(fleet.computer(BYSTANDER)?, &sign)?;

    let (ok, value) = limit(&[&owner, &subject])?;
    assert!(
        ok && field(&value, "/public_key") == field(&created, "/public_key"),
        "{value}"
    );
    succeeds(fleet.computer(SUBJECT)?, &sign)?;
    refused_by_policy((fleet.computer(BYSTANDER)?, &other), fleet.computer(OWNER)?, &sign, pin)?;

    let (ok, value) = limit(&[&owner])?;
    assert!(ok && field(&value, "/members/0/this_computer") == true, "{value}");
    let (ok, value) = limit(&[&owner, &subject])?;
    assert!(
        !ok && field(&value, "/error").to_string().contains("only get shorter"),
        "{value}"
    );
    for restarted in [false, true] {
        if restarted {
            fleet.stop(OWNER)?;
            sign_here(fleet.computer(OWNER)?, pin)?;
            fleet.start(OWNER)?;
            wait_connected(&fleet, SUBJECT, OWNER, PAIRING)?.ok_or("no session after the restart")?;
        }
        let at_owner = fleet.computer(OWNER)?;
        refused_by_policy((fleet.computer(SUBJECT)?, &subject), at_owner, &sign, pin)?;
        sign_here(at_owner, pin)?;
    }
    Ok(())
}

fn sign_here(owner: &Computer, pin: &str) -> Result<(), Error> {
    let signed = vault::sign(&owner.path, &vault::ServiceEnclave, "build", "build.stage", &[1; 32])?;
    assert_eq!(signed.identity.fingerprint, pin);
    Ok(())
}
