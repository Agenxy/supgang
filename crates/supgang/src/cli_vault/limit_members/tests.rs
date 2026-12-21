use std::process::ExitCode;

use super::{Request, run};
use crate::vault::{
    AgentPolicy, VAULT_FILE_NAME, keygen_agent,
    tests::{Software, state_directory},
};

#[test]
fn without_a_terminal_the_change_needs_its_own_flag_and_both_lists_are_shown() -> Result<(), Box<dyn std::error::Error>>
{
    let (_temporary, path) = state_directory()?;
    let policy = AgentPolicy::new(vec!["build.stage".to_owned()], None)?;
    let key = keygen_agent(&path, &Software, "build", "", &policy)?;
    let local = crate::state::open_read_only(&path)?
        .identity()
        .device
        .node_id()
        .to_string();
    let members = [local.clone()];
    let mut request = Request {
        name: "build",
        expected_fingerprint: &key.fingerprint,
        members: &members,
        accepted: false,
        owner_present: false,
    };
    let before = std::fs::read(path.join(VAULT_FILE_NAME))?;
    let (mut output, mut shown) = (Vec::new(), Vec::new());
    let refused = run(&path, &request, true, &mut output, &mut shown)
        .err()
        .ok_or("it changed the key without a confirmation")?;
    assert!(
        refused.message.contains("--accept-permanent-limit"),
        "{}",
        refused.message
    );
    assert_eq!(std::fs::read(path.join(VAULT_FILE_NAME))?, before);

    request.accepted = true;
    shown.clear();
    assert_eq!(run(&path, &request, true, &mut output, &mut shown)?, ExitCode::SUCCESS);
    let shown = String::from_utf8(shown)?;
    for expected in [
        "Key: build",
        &key.fingerprint,
        "every current member",
        &format!("  {local} "),
        "(this computer)",
        "cannot be undone",
    ] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }
    let value: serde_json::Value = serde_json::from_slice(&output)?;
    for (pointer, expected) in [
        ("/fingerprint", key.fingerprint.as_str().into()),
        ("/previous_members", serde_json::Value::Null),
        ("/members/0/node_id", local.as_str().into()),
        ("/changed", true.into()),
        ("/reversible", false.into()),
    ] {
        assert_eq!(value.pointer(pointer), Some(&expected), "{pointer}");
    }
    Ok(())
}
