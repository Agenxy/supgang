//! A limit only starts when the audit can take all of it.

use super::{Hive, Software, TestResult, VaultError, limit_members, sign};
use crate::vault::agent_audit::room_tests::{Written, bytes_for, fill, fill_to_second_last};

/// The agent audit, every segment and its head.
fn audit(hive: &Hive) -> std::io::Result<Vec<(std::ffi::OsString, Vec<u8>)>> {
    let mut files = Vec::new();
    for file in std::fs::read_dir(&hive.path)? {
        let file = file?;
        if file.file_name().to_string_lossy().starts_with("vault-a") {
            files.push((file.file_name(), std::fs::read(file.path())?));
        }
    }
    files.sort();
    Ok(files)
}

#[test]
fn without_room_for_all_of_it_both_checks_refuse_and_nothing_changes() -> TestResult {
    let [reserve, activate] = bytes_for(Written::Limit, "build", "build.stage")?;
    let signature: usize = bytes_for(Written::Signature, "build", "build.stage")?.iter().sum();
    // One record, both but no signature, and one byte too few.
    for room in [reserve, reserve + activate, reserve + activate + signature - 1] {
        let hive = Hive::new()?;
        let confirmed = hive.preview(&[hive.local])?;
        fill(&hive.path, room)?;
        let before = (hive.vault_file()?, audit(&hive)?);
        let refused = [
            hive.preview(&[hive.local]).map(|_| ()),
            limit_members(&hive.path, &Software, &confirmed),
        ];
        for result in refused {
            let error = result.err().ok_or("it was accepted")?;
            assert!(matches!(error, VaultError::AgentAuditNoRoom));
            let text = error.to_string();
            assert!(
                text.contains("audit is full") && text.contains("nothing changed"),
                "{text}"
            );
        }
        assert!((hive.vault_file()?, audit(&hive)?) == before, "{room}");
        // The key is as it was: it signs if the audit has room for that.
        let signed = sign(&hive.path, &Software, "build", "build.stage", &[1; 32]);
        assert_eq!(signed.is_ok(), room >= signature, "{room}");
    }
    Ok(())
}

#[test]
fn exactly_enough_room_is_enough_for_the_limit_and_one_signature() -> TestResult {
    let hive = Hive::new()?;
    let change: usize = bytes_for(Written::Limit, "build", "build.stage")?.iter().sum();
    let signature: usize = bytes_for(Written::Signature, "build", "build.stage")?.iter().sum();
    fill(&hive.path, change + signature)?;
    hive.limit(&[hive.local])?;
    hive.signs_locally()?;
    assert!(matches!(hive.signs_locally(), Err(VaultError::AgentAuditFull)));
    Ok(())
}

#[test]
fn a_limit_can_continue_in_the_last_segment() -> TestResult {
    let hive = Hive::new()?;
    let [reserve, activate] = bytes_for(Written::Limit, "build", "build.stage")?;
    // The second record does not fit behind the first by one byte.
    fill_to_second_last(&hive.path, reserve + activate - 1)?;
    hive.limit(&[hive.local, hive.first])?;
    hive.signs_locally()?;
    hive.signs_for(hive.first)?;
    assert!(hive.path.join("vault-agent-audit-0015.log").exists());
    Ok(())
}

#[test]
fn an_interrupted_limit_can_be_finished_in_an_audit_that_filled_up_since() -> TestResult {
    let hive = Hive::new()?;
    let policy = super::AgentPolicy::new(vec!["build.stage".to_owned()], None)?;
    let other = super::keygen_agent(&hive.path, &Software, "other", "", &policy)?;
    let change: usize = bytes_for(Written::Limit, "build", "build.stage")?.iter().sum();
    let signature: usize = bytes_for(Written::Signature, "build", "build.stage")?.iter().sum();
    fill(&hive.path, change + signature)?;
    // The vault holds the new list, and its activation is missing.
    assert!(matches!(
        hive.interrupted(&[hive.local], 2),
        Err(VaultError::MemberAuthority)
    ));
    assert!(matches!(hive.signs_locally(), Err(VaultError::MemberLimitUnfinished)));
    // Another key uses what is free, but not the room to finish.
    let sign_other = || sign(&hive.path, &Software, "other", "build.stage", &[2; 32]);
    assert_eq!(sign_other()?.identity, other);
    assert!(matches!(sign_other(), Err(VaultError::AgentAuditFull)));
    hive.limit(&[hive.local])?;
    assert!(!hive.preview(&[hive.local])?.changes());
    Ok(())
}
