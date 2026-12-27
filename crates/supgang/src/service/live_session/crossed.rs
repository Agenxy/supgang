//! Which of two sessions both ends keep when their dials crossed.
//!
//! Each end may finish the two in a different order, so neither order nor
//! timing may decide: an end that closed one while its peer closed the other
//! would leave the pair with none. Only what both ends see alike counts: the
//! kind of path first, then who dialled.

use std::net::SocketAddr;

use crate::{
    ids::NodeId,
    service::{ConnectionOrigin, liveness::is_worse_path, peer_actor::is_preferred},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kept {
    Existing,
    Offered,
}

/// The session both ends keep, or nothing when the two rank the same: the
/// same end dialled both, over the same kind of path.
pub(super) fn kept(existing: (SocketAddr, bool), offered: (SocketAddr, bool)) -> Option<Kept> {
    if is_worse_path(existing.0, offered.0) {
        return Some(Kept::Existing);
    }
    if is_worse_path(offered.0, existing.0) {
        return Some(Kept::Offered);
    }
    match (existing.1, offered.1) {
        (true, false) => Some(Kept::Existing),
        (false, true) => Some(Kept::Offered),
        _ => None,
    }
}

/// Whether `offered` replaces a session still proving itself.
pub(super) fn beats_pending(
    local: NodeId,
    peer: NodeId,
    pending: (SocketAddr, ConnectionOrigin),
    offered: (SocketAddr, ConnectionOrigin),
) -> bool {
    let rank = |(address, origin): (SocketAddr, ConnectionOrigin)| (address, is_preferred(local, peer, origin));
    kept(rank(pending), rank(offered)) == Some(Kept::Offered)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::{Kept, beats_pending, kept};
    use crate::{ids::NodeId, service::ConnectionOrigin};

    #[test]
    fn both_ends_keep_the_same_session_whichever_they_finish_first() {
        let lan = SocketAddr::from(([192, 168, 1, 20], 44_330));
        let internet = SocketAddr::from(([203, 0, 113, 20], 44_330));
        let relayed = crate::relay_flow::socket::flow_address(1);
        for first in [lan, internet, relayed] {
            for second in [lan, internet, relayed] {
                // One end finishes the fallback first, the other the preferred.
                let fallback_first = kept((first, false), (second, true));
                let preferred_first = kept((second, true), (first, false));
                assert!(
                    matches!(
                        (fallback_first, preferred_first),
                        (Some(Kept::Existing), Some(Kept::Offered)) | (Some(Kept::Offered), Some(Kept::Existing))
                    ),
                    "{first} and {second}: {fallback_first:?}, {preferred_first:?}"
                );
            }
        }
        assert_eq!(kept((relayed, true), (internet, false)), Some(Kept::Offered));
        assert_eq!(kept((lan, false), (internet, true)), Some(Kept::Existing));
        assert_eq!(kept((internet, false), (internet, true)), Some(Kept::Offered));
        assert_eq!(kept((internet, true), (internet, true)), None);
    }

    #[test]
    fn simultaneous_replacement_proofs_choose_the_same_connection() {
        use ConnectionOrigin::{Inbound, Outbound};
        let (lower, higher) = (NodeId::from_bytes([1; 32]), NodeId::from_bytes([2; 32]));
        let internet = SocketAddr::from(([203, 0, 113, 20], 44_330));
        let relayed = crate::relay_flow::socket::flow_address(1);
        assert!(beats_pending(lower, higher, (internet, Inbound), (internet, Outbound)));
        assert!(beats_pending(higher, lower, (internet, Outbound), (internet, Inbound)));
        assert!(!beats_pending(lower, higher, (internet, Outbound), (internet, Inbound)));
        // A better path wins whoever dialled it.
        assert!(!beats_pending(lower, higher, (internet, Inbound), (relayed, Outbound)));
        assert!(beats_pending(higher, lower, (relayed, Inbound), (internet, Outbound)));
    }
}
