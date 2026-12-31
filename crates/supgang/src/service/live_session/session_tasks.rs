//! The bounded session attempts in flight, and which of them a network change
//! makes obsolete.
//!
//! Dials and accepted handshakes use the interfaces as they are, while the
//! service learns of a change at its next interface poll. In between, a
//! computer that has just arrived is already talking to its peers on the new
//! network. Ending those attempts along with the obsolete ones would leave a
//! peer proving a session this end has dropped: the peer then backs off, and
//! its per-source handshake allowance is spent on nothing.

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
};

use tokio::task::{AbortHandle, Id, JoinError};

use super::{OutboundDials, SessionTaskResult, finishing::Finishing};
use crate::{
    ids::NodeId,
    network::InterfaceNetwork,
    service::{
        active::ActiveConnection,
        retry_schedule::{should_attempt_peer, wants_on_link_path},
    },
};

/// The networks this computer was on when an attempt began.
#[derive(Clone, Debug, Default)]
pub(in crate::service) struct Footing {
    networks: Vec<InterfaceNetwork>,
    /// The networks among them that a remote address of the attempt was on.
    links: Vec<InterfaceNetwork>,
}

impl Footing {
    /// The footing of an attempt that begins now with `remotes`.
    pub(super) fn now(remotes: impl IntoIterator<Item = IpAddr>) -> Self {
        Self::on(crate::network::interface_networks().unwrap_or_default(), remotes)
    }

    pub(super) fn on(networks: Vec<InterfaceNetwork>, remotes: impl IntoIterator<Item = IpAddr>) -> Self {
        let remotes = remotes
            .into_iter()
            .map(|remote| remote.to_canonical())
            .collect::<Vec<_>>();
        let links = networks
            .iter()
            .copied()
            .filter(|network| remotes.iter().any(|remote| network.contains(*remote)))
            .collect();
        Self { networks, links }
    }

    /// Whether the attempt is still good on `networks`: it began on exactly
    /// these, or its peer is on a link this computer has not left.
    pub(super) fn holds(&self, networks: &[InterfaceNetwork]) -> bool {
        (!networks.is_empty() && self.networks == networks) || self.links.iter().any(|link| networks.contains(link))
    }
}

/// A tracked direct dial.
pub(super) struct Dial {
    pub(super) peer: NodeId,
    /// Whether it holds the round's slot.
    pub(super) claims_round: bool,
    /// Tells a dial begun without a direct session that one now exists.
    pub(super) yields: Option<tokio::sync::watch::Sender<bool>>,
}

struct Attempt {
    handle: AbortHandle,
    footing: Footing,
    dial: Option<Dial>,
}

/// One pool of session attempts. The callers bound its length.
#[derive(Default)]
pub(in crate::service) struct SessionTasks {
    tasks: Finishing<SessionTaskResult>,
    /// Every attempt still wanted. A task missing here was ended as obsolete,
    /// and its result is discarded.
    wanted: HashMap<Id, Attempt>,
}

impl SessionTasks {
    pub(super) fn spawn(
        &mut self,
        footing: Footing,
        dial: Option<Dial>,
        attempt: impl Future<Output = SessionTaskResult> + Send + 'static,
    ) {
        let handle = self.tasks.spawn(attempt);
        self.wanted.insert(handle.id(), Attempt { handle, footing, dial });
    }

    pub(in crate::service) fn len(&self) -> usize {
        self.wanted.len()
    }

    /// The next finished attempt that is still wanted, with its footing.
    pub(super) fn try_join_next(&mut self) -> Option<Result<(Footing, SessionTaskResult), JoinError>> {
        loop {
            let joined = self.tasks.try_join_next()?;
            let id = joined.as_ref().map_or_else(JoinError::id, |(id, _)| *id);
            if let Some(attempt) = self.wanted.remove(&id) {
                return Some(joined.map(|(_, result)| (attempt.footing, result)));
            }
        }
    }

    /// Tells the dials that a peer's own connection has overtaken to yield.
    ///
    /// A first packet sent before the peer was listening is repeated a second
    /// or more later, long after the peer connected by itself. Left alone it
    /// makes a second session that replaces the first one just as tunnels
    /// start on it. A dial that can reach the peer on an attached network
    /// goes on while the session does not use one.
    pub(in crate::service) fn yield_to_sessions(&self, active: &BTreeMap<NodeId, ActiveConnection>) {
        let networks = crate::network::interface_networks().unwrap_or_default();
        for attempt in self.wanted.values() {
            let Some((peer, yields)) = attempt
                .dial
                .as_ref()
                .and_then(|dial| Some((dial.peer, dial.yields.as_ref()?)))
            else {
                continue;
            };
            if !should_attempt_peer(active, peer)
                && (attempt.footing.links.is_empty() || !wants_on_link_path(active, peer, &networks))
            {
                yields.send_replace(true);
            }
        }
    }

    /// Waits until an attempt has finished, without taking its result.
    pub(super) async fn finished(&mut self) {
        self.tasks.finished().await;
    }

    /// Ends every attempt that does not hold on `networks`, and records the
    /// direct dials that go on in `dials`.
    pub(super) fn end_obsolete(&mut self, networks: &[InterfaceNetwork], dials: &mut OutboundDials) {
        self.wanted.retain(|_, attempt| {
            let holds = attempt.footing.holds(networks);
            if !holds {
                attempt.handle.abort();
            } else if let Some(dial) = &attempt.dial {
                dials.start(dial.peer, dial.claims_round);
            }
            holds
        });
    }

    pub(in crate::service) async fn shutdown(&mut self) {
        self.wanted.clear();
        self.tasks.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::{Dial, Footing, OutboundDials, SessionTaskResult, SessionTasks};
    use crate::{ids::NodeId, network::InterfaceNetwork};
    use std::net::IpAddr;

    fn network(address: [u8; 4]) -> InterfaceNetwork {
        InterfaceNetwork::new(address.into(), [255, 255, 255, 0].into())
    }

    #[test]
    fn an_attempt_holds_on_its_own_networks_or_on_a_link_not_left() {
        let (home, hotel) = (network([192, 168, 1, 2]), network([10, 0, 0, 2]));
        let (at_home, far) = (IpAddr::from([192, 168, 1, 1]), IpAddr::from([203, 0, 113, 1]));
        // Begun after the move, before the poll that reports it.
        assert!(Footing::on(vec![home], [far]).holds(&[home]));
        // Begun on the network just left.
        assert!(!Footing::on(vec![hotel], [far]).holds(&[home]));
        assert!(!Footing::on(vec![hotel], [IpAddr::from([10, 0, 0, 1])]).holds(&[home]));
        // Another interface changed: only a peer on the kept link is safe.
        assert!(Footing::on(vec![home, hotel], [at_home]).holds(&[home]));
        assert!(!Footing::on(vec![home, hotel], [far]).holds(&[home]));
        // The same prefix with another address of ours is another network.
        assert!(!Footing::on(vec![home], [at_home]).holds(&[network([192, 168, 1, 7])]));
        // Unreadable interfaces vouch for nothing.
        assert!(!Footing::on(Vec::new(), [far]).holds(&[]));
    }

    #[test]
    fn a_network_change_ends_only_obsolete_attempts_and_their_dials() -> Result<(), Box<dyn std::error::Error>> {
        crate::transport::build_runtime()?.block_on(async {
            let (home, hotel) = (network([192, 168, 1, 2]), network([10, 0, 0, 2]));
            let (kept, ended) = (NodeId::from_bytes([1; 32]), NodeId::from_bytes([2; 32]));
            let mut dials = OutboundDials::default();
            let mut tasks = SessionTasks::default();
            for (peer, claims_round, on) in [(kept, false, home), (ended, true, hotel)] {
                dials.start(peer, claims_round);
                tasks.spawn(
                    Footing::on(vec![on], []),
                    Some(Dial {
                        peer,
                        claims_round,
                        yields: None,
                    }),
                    std::future::pending::<SessionTaskResult>(),
                );
            }
            dials.clear();
            tasks.end_obsolete(&[home], &mut dials);
            assert_eq!(tasks.len(), 1);
            assert!(dials.dialing(&kept));
            assert!(!dials.dialing(&ended) && !dials.round_in_flight());
            // The ended task's cancellation is not reported as a failure.
            while tasks.tasks.unfinished() > 1 {
                tokio::task::yield_now().await;
                assert!(tasks.try_join_next().is_none());
            }
        });
        Ok(())
    }
}
