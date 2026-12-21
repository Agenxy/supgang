use super::{CommandError, ErrorClass, render};
use crate::control::{ControlError, ErrorCode};

/// Every class, kept exhaustive by [`exhaustive`].
const ALL: [ErrorClass; 23] = [
    ErrorClass::ServiceUnresponsive,
    ErrorClass::ServiceBusy,
    ErrorClass::ServiceUnavailable,
    ErrorClass::LocalStateInvalid,
    ErrorClass::PeerUnknown,
    ErrorClass::SelectorAmbiguous,
    ErrorClass::SelectorInvalid,
    ErrorClass::PeerRevoked,
    ErrorClass::PeerBlocked,
    ErrorClass::BlockNotSaved,
    ErrorClass::RemoteSigningOff,
    ErrorClass::GangNameRemoved,
    ErrorClass::PeerRecordUnavailable,
    ErrorClass::PeerNotConnected,
    ErrorClass::PeerAtCapacity,
    ErrorClass::PeerFull,
    ErrorClass::RuntimeFull,
    ErrorClass::SessionFailed,
    ErrorClass::AuthorizationLapsed,
    ErrorClass::Refused,
    ErrorClass::UpstreamUnavailable,
    ErrorClass::InvalidName,
    ErrorClass::RootOperationBusy,
];

/// Fails to compile when a class is added without being listed in [`ALL`].
const fn exhaustive(class: ErrorClass) -> usize {
    match class {
        ErrorClass::ServiceUnresponsive
        | ErrorClass::ServiceBusy
        | ErrorClass::ServiceUnavailable
        | ErrorClass::LocalStateInvalid
        | ErrorClass::PeerUnknown
        | ErrorClass::SelectorAmbiguous
        | ErrorClass::SelectorInvalid
        | ErrorClass::PeerRevoked
        | ErrorClass::PeerBlocked
        | ErrorClass::BlockNotSaved
        | ErrorClass::RemoteSigningOff
        | ErrorClass::GangNameRemoved
        | ErrorClass::PeerRecordUnavailable
        | ErrorClass::PeerNotConnected
        | ErrorClass::PeerAtCapacity
        | ErrorClass::PeerFull
        | ErrorClass::RuntimeFull
        | ErrorClass::SessionFailed
        | ErrorClass::AuthorizationLapsed
        | ErrorClass::Refused
        | ErrorClass::UpstreamUnavailable
        | ErrorClass::InvalidName
        | ErrorClass::RootOperationBusy => ALL.len(),
    }
}

fn name(class: ErrorClass) -> Result<String, Box<dyn std::error::Error>> {
    Ok(serde_json::to_value(class)?
        .as_str()
        .ok_or("class did not serialize as a string")?
        .to_owned())
}

#[test]
fn exactly_four_classes_are_local_faults_spelled_as_consumers_match_them() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(exhaustive(ErrorClass::ServiceBusy), 23);
    let mut local = Vec::new();
    for class in ALL {
        if class.is_local_fault() {
            local.push(name(class)?);
        }
    }
    assert_eq!(
        local,
        [
            "service_unresponsive",
            "service_busy",
            "service_unavailable",
            "local_state_invalid"
        ]
    );
    Ok(())
}

#[test]
fn the_integration_contract_documents_every_code_once() -> Result<(), Box<dyn std::error::Error>> {
    let contract = include_str!("../../../../docs/integration/error-codes.md");
    let mut names = std::collections::BTreeSet::new();
    for class in ALL {
        let name = name(class)?;
        assert!(contract.contains(&format!("`{name}`")), "{name} is not documented");
        assert!(names.insert(name), "two classes share a code");
    }
    Ok(())
}

#[test]
fn a_disconnected_peer_keeps_its_own_code_and_unknown_service_codes_stay_unclassed() {
    assert_eq!(
        ErrorClass::from_control(ErrorCode::NotConnected),
        Some(ErrorClass::PeerNotConnected)
    );
    assert_eq!(
        ErrorClass::from_control(ErrorCode::SessionFailed),
        Some(ErrorClass::SessionFailed)
    );
    assert_eq!(
        ErrorClass::from_control(ErrorCode::Revoked),
        Some(ErrorClass::PeerRevoked)
    );
    assert_eq!(
        ErrorClass::from_control(ErrorCode::ServiceStopping),
        Some(ErrorClass::ServiceUnavailable)
    );
    assert_eq!(ErrorClass::from_control(ErrorCode::Unknown), None);
}

#[test]
fn a_resolve_answer_sends_only_peer_record_codes_over_the_control_socket() {
    for class in ALL {
        let sent = class.to_control();
        assert_eq!(
            sent.is_some(),
            matches!(
                class,
                ErrorClass::PeerUnknown | ErrorClass::PeerRevoked | ErrorClass::PeerRecordUnavailable
            ),
            "{class:?}"
        );
        if let Some(code) = sent {
            assert_eq!(
                ErrorClass::from_control(code),
                Some(class),
                "{class:?} does not round-trip"
            );
        }
    }
}

#[test]
fn client_failures_are_classed_by_their_kind() {
    let class = |error: ControlError| CommandError::from(error).class;
    assert_eq!(
        class(ControlError::Unresponsive { seconds: 10 }),
        Some(ErrorClass::ServiceUnresponsive)
    );
    assert_eq!(
        class(ControlError::Io(std::io::Error::other("closed"))),
        Some(ErrorClass::ServiceUnavailable)
    );
    assert_eq!(
        class(ControlError::InvalidResponse),
        Some(ErrorClass::ServiceUnavailable)
    );
    assert_eq!(
        class(ControlError::InsecurePermissions),
        Some(ErrorClass::LocalStateInvalid)
    );
    assert_eq!(class(ControlError::WrongPeer), Some(ErrorClass::LocalStateInvalid));
    assert_eq!(class(ControlError::InvalidRequest), None);
    assert_eq!(CommandError::from("plain").class, None);
}

#[test]
fn the_envelope_adds_code_only_when_the_failure_has_one() -> Result<(), Box<dyn std::error::Error>> {
    let rendered = |code| -> Result<serde_json::Value, Box<dyn std::error::Error>> {
        let (mut output, mut error) = (Vec::new(), Vec::new());
        let status = render(true, "the reason", code, &mut output, &mut error);
        assert_ne!(status, std::process::ExitCode::SUCCESS);
        Ok(serde_json::from_slice(&output)?)
    };
    assert_eq!(
        rendered(Some(ErrorClass::ServiceBusy))?,
        serde_json::json!({
            "schema": "supgang.error/v1",
            "status": "error",
            "error": "the reason",
            "code": "service_busy",
        })
    );
    assert_eq!(
        rendered(None)?,
        serde_json::json!({"schema": "supgang.error/v1", "status": "error", "error": "the reason"})
    );
    Ok(())
}
