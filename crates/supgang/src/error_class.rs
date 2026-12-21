//! Stable machine-readable classes of command failures.
//!
//! The `supgang.error/v1` envelope carries one as its optional `code`, so a
//! local consumer can branch on the class instead of the English `error`
//! text. The classes, and which of them mean "this computer's Supgang is in
//! trouble" rather than "this is the answer about the peer", are the stable
//! contract in `docs/integration/error-codes.md`.

use core::fmt;
use std::{io::Write, process::ExitCode};

use serde::Serialize;

use crate::control::{ControlError, ErrorCode};

/// The exit status of a failed command, as `cli` uses.
const EXIT_FAILURE: u8 = 3;

/// Why a command failed, as the `code` of its error envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// The local service accepted the request but did not answer in time.
    ServiceUnresponsive,
    /// The local service is running but cannot take the request now.
    ServiceBusy,
    /// The local service could not be reached, is stopping, or is not one
    /// this client can talk to.
    ServiceUnavailable,
    /// This computer's own state or its permissions failed validation.
    LocalStateInvalid,
    /// No known computer matches the selector.
    PeerUnknown,
    /// Several computers match the selector.
    SelectorAmbiguous,
    /// The selector is not a well-formed name, tag, fingerprint or node ID.
    SelectorInvalid,
    /// The selected computer is revoked.
    PeerRevoked,
    /// The owner blocked the selected computer on this one.
    PeerBlocked,
    /// The member is blocked now, but not after the service restarts.
    BlockNotSaved,
    /// The peer's owner refuses signing and key creation for other members.
    RemoteSigningOff,
    /// The selector is a gang name the owner removed.
    GangNameRemoved,
    /// The computer is known but has no fresh, non-conflicted signed record.
    PeerRecordUnavailable,
    /// Tunnel setup: the peer is not connected right now.
    PeerNotConnected,
    /// Tunnel setup: the peer has no free tunnel slot.
    PeerAtCapacity,
    /// Tunnel setup: this computer's tunnel budget for the peer is in use.
    PeerFull,
    /// Tunnel setup: this computer's total tunnel budget is in use.
    RuntimeFull,
    /// Tunnel setup: the session failed while the tunnel was being set up.
    SessionFailed,
    /// Tunnel setup: the session authorization lapsed.
    AuthorizationLapsed,
    /// Tunnel setup: the peer refused the named service.
    Refused,
    /// Tunnel setup: the peer's own server did not accept the connection.
    UpstreamUnavailable,
    /// The service name is invalid.
    InvalidName,
    /// Another root or state-changing operation is in flight.
    RootOperationBusy,
}

impl ErrorClass {
    /// Whether the failure is about this computer's Supgang and says nothing
    /// about the peer, so a consumer keeps what it cached about the peer.
    #[must_use]
    pub const fn is_local_fault(self) -> bool {
        matches!(
            self,
            Self::ServiceUnresponsive | Self::ServiceBusy | Self::ServiceUnavailable | Self::LocalStateInvalid
        )
    }

    /// The class of a coded local-control refusal; `None` for a class this
    /// client does not know.
    #[must_use]
    pub const fn from_control(code: ErrorCode) -> Option<Self> {
        Some(match code {
            ErrorCode::PeerAtCapacity => Self::PeerAtCapacity,
            ErrorCode::PeerFull => Self::PeerFull,
            ErrorCode::RuntimeFull => Self::RuntimeFull,
            ErrorCode::SessionFailed => Self::SessionFailed,
            ErrorCode::NotConnected => Self::PeerNotConnected,
            ErrorCode::AuthorizationLapsed => Self::AuthorizationLapsed,
            ErrorCode::Revoked => Self::PeerRevoked,
            ErrorCode::PeerBlocked => Self::PeerBlocked,
            ErrorCode::BlockNotSaved => Self::BlockNotSaved,
            ErrorCode::RemoteSigningOff => Self::RemoteSigningOff,
            ErrorCode::Refused => Self::Refused,
            ErrorCode::UpstreamUnavailable => Self::UpstreamUnavailable,
            ErrorCode::InvalidName => Self::InvalidName,
            ErrorCode::RootOperationBusy => Self::RootOperationBusy,
            ErrorCode::ServiceBusy => Self::ServiceBusy,
            ErrorCode::ServiceStopping => Self::ServiceUnavailable,
            ErrorCode::PeerUnknown => Self::PeerUnknown,
            ErrorCode::RecordUnavailable => Self::PeerRecordUnavailable,
            ErrorCode::Unknown => return None,
        })
    }

    /// The local-control code a service sends for this class of a resolve
    /// answer; `None` where the class is the client's own.
    #[must_use]
    pub const fn to_control(self) -> Option<ErrorCode> {
        match self {
            Self::PeerUnknown => Some(ErrorCode::PeerUnknown),
            Self::PeerRevoked => Some(ErrorCode::Revoked),
            Self::PeerRecordUnavailable => Some(ErrorCode::RecordUnavailable),
            _ => None,
        }
    }

    /// The class of a local-control client failure.
    #[must_use]
    pub const fn from_control_error(error: &ControlError) -> Option<Self> {
        match error {
            ControlError::Unresponsive { .. } => Some(Self::ServiceUnresponsive),
            ControlError::Io(_) | ControlError::InvalidResponse => Some(Self::ServiceUnavailable),
            ControlError::Storage(_)
            | ControlError::UnsafeSocketPath
            | ControlError::InsecurePermissions
            | ControlError::WrongPeer => Some(Self::LocalStateInvalid),
            ControlError::InvalidRequest => None,
        }
    }
}

/// A command failure: the message shown to people and, where it has one, its
/// stable class.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandError {
    /// The stable class, absent when the failure has no defined one.
    pub class: Option<ErrorClass>,
    /// Human-readable failure with no secret material.
    pub message: String,
}

impl CommandError {
    /// A failure of a known class.
    #[must_use]
    pub fn new(class: ErrorClass, message: impl Into<String>) -> Self {
        Self {
            class: Some(class),
            message: message.into(),
        }
    }

    /// A failure reading or validating this computer's own state.
    #[must_use]
    pub fn local_state(message: impl fmt::Display) -> Self {
        Self::new(ErrorClass::LocalStateInvalid, message.to_string())
    }

    /// A reply of the wrong kind, from a service this client cannot use.
    #[must_use]
    pub fn unexpected_reply() -> Self {
        Self::new(
            ErrorClass::ServiceUnavailable,
            "local service returned an unexpected response",
        )
    }

    /// A refusal the local service sent, with the class its code names.
    #[must_use]
    pub fn from_reply(code: Option<ErrorCode>, message: String) -> Self {
        Self {
            class: code.and_then(ErrorClass::from_control),
            message,
        }
    }

    /// The local-control refusal a service sends for this failure.
    #[must_use]
    pub fn into_reply(self) -> crate::control::ControlReply {
        crate::control::ControlReply::Error {
            code: self.class.and_then(ErrorClass::to_control),
            message: self.message,
        }
    }
}

impl fmt::Display for CommandError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for CommandError {}

impl From<String> for CommandError {
    fn from(message: String) -> Self {
        Self { class: None, message }
    }
}

impl From<&str> for CommandError {
    fn from(message: &str) -> Self {
        Self::from(message.to_owned())
    }
}

impl From<ControlError> for CommandError {
    fn from(error: ControlError) -> Self {
        Self {
            class: ErrorClass::from_control_error(&error),
            message: error.to_string(),
        }
    }
}

impl From<CommandError> for String {
    fn from(error: CommandError) -> Self {
        error.message
    }
}

/// The `supgang.error/v1` envelope; `code` is additive, so v1 readers that
/// do not know it keep working.
#[derive(Debug, Serialize)]
struct ErrorOutput<'a> {
    schema: &'static str,
    status: &'static str,
    error: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<ErrorClass>,
}

/// Renders a failure as the JSON envelope or a human `error:` line; the exit
/// status is a failure either way.
pub fn render(
    json: bool,
    message: &str,
    code: Option<ErrorClass>,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let rendered = if json {
        crate::cli::render_json(
            &ErrorOutput {
                schema: "supgang.error/v1",
                status: "error",
                error: message,
                code,
            },
            output,
            error,
        )
    } else if writeln!(error, "error: {message}").is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_FAILURE)
    };
    if rendered == ExitCode::SUCCESS {
        ExitCode::from(EXIT_FAILURE)
    } else {
        rendered
    }
}

#[cfg(test)]
mod tests;
