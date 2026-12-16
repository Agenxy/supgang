//! Typed post-authentication bidirectional stream dispatch.

use quinn::{Connection, RecvStream, SendStream};
use thiserror::Error;

const STREAM_VERSION: u16 = 1;
const HEADER_BYTES: usize = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamKind {
    Sync = 1,
    Update = 2,
    Service = 3,
    AgentSign = 4,
    AgentKeygen = 5,
    /// Pull of a newer root-signed relay-grant list (ADR 0016). Opened only
    /// toward a peer that announced one, so older runtimes never receive it.
    RelayGrants = 6,
    /// A relayed flow (ADR 0016): requester to relay, or relay to target.
    /// Opened only toward a peer that announced relay-grant support.
    Relay = 7,
    /// Fetch of the peer's root-signed gang-name map, opened only towards a
    /// peer that announced one, so an older peer never receives it.
    GangNames = 8,
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum StreamError {
    #[error("authenticated peer stream transport failed")]
    Transport,
    #[error("authenticated peer stream type is invalid")]
    Invalid,
}

pub async fn open(connection: &Connection, kind: StreamKind) -> Result<(SendStream, RecvStream), StreamError> {
    let (mut send, receive) = connection.open_bi().await.map_err(|_| StreamError::Transport)?;
    send.write_all(&header(kind))
        .await
        .map_err(|_| StreamError::Transport)?;
    Ok((send, receive))
}

pub async fn accept(connection: &Connection) -> Result<(StreamKind, SendStream, RecvStream), StreamError> {
    let (send, mut receive) = connection.accept_bi().await.map_err(|_| StreamError::Transport)?;
    let mut bytes = [0_u8; HEADER_BYTES];
    tokio::time::timeout(std::time::Duration::from_secs(5), receive.read_exact(&mut bytes))
        .await
        .map_err(|_| StreamError::Transport)?
        .map_err(|_| StreamError::Transport)?;
    let kind = match bytes {
        [0, 1, 1] => StreamKind::Sync,
        [0, 1, 2] => StreamKind::Update,
        [0, 1, 3] => StreamKind::Service,
        [0, 1, 4] => StreamKind::AgentSign,
        [0, 1, 5] => StreamKind::AgentKeygen,
        [0, 1, 6] => StreamKind::RelayGrants,
        [0, 1, 7] => StreamKind::Relay,
        [0, 1, 8] => StreamKind::GangNames,
        _ => return Err(StreamError::Invalid),
    };
    Ok((kind, send, receive))
}

const fn header(kind: StreamKind) -> [u8; HEADER_BYTES] {
    let version = STREAM_VERSION.to_be_bytes();
    [version[0], version[1], kind as u8]
}

#[cfg(test)]
mod tests {
    use super::{StreamKind, header};

    #[test]
    fn stream_headers_are_fixed_and_unambiguous() {
        assert_eq!(header(StreamKind::Sync), [0, 1, 1]);
        assert_eq!(header(StreamKind::Update), [0, 1, 2]);
        assert_eq!(header(StreamKind::AgentSign), [0, 1, 4]);
        assert_eq!(header(StreamKind::AgentKeygen), [0, 1, 5]);
        assert_eq!(header(StreamKind::RelayGrants), [0, 1, 6]);
        assert_eq!(header(StreamKind::Relay), [0, 1, 7]);
        assert_eq!(header(StreamKind::GangNames), [0, 1, 8]);
    }
}
