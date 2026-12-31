//! Retires a connection whose path went silent without any local sign.
//!
//! Leaving a network usually changes this computer's interfaces, and
//! `active::retire_unroutable` acts on that at once. A network can also be
//! left with nothing locally visible: a hotel that reuses the home subnet and
//! issues the laptop its home address leaves every interface identical, so the
//! connection over the departed LAN would be reported live, and redialing
//! suppressed, until QUIC's idle timeout. Keepalives guarantee that a live
//! peer is heard from at least every keepalive interval, so a connection that
//! has received nothing for longer than that is probed (`liveness`), and
//! retired only if the probe confirms it is gone. A starved or briefly lossy
//! connection that still answers is kept.
//!
//! The same probe decides a connection to a global address whose on-link
//! network this computer left. If this computer dialed it, QUIC may already
//! have carried it, with its tunnels, to the new network; if the peer dialed
//! it, it is dead, because a QUIC client ignores a moved server. One bounded
//! probe per connection and network change tells them apart.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use tokio::{task::JoinSet, time::Instant};

use super::{
    active::{ActiveConnection, LINK_LEFT},
    liveness,
};
use crate::{ids::NodeId, network::InterfaceNetwork};

/// Received nothing for this long: two missed keepalive acknowledgements plus
/// scheduling slack (`transport::KEEP_ALIVE_SECONDS`).
const SILENCE: Duration = Duration::from_secs(2 * crate::transport::KEEP_ALIVE_SECONDS + 2);

/// How soon a finished probe is acted on: a connection found dead suppresses
/// redialing until it is retired.
const PROBE_REAP: Duration = Duration::from_millis(50);

struct Heard {
    connection: usize,
    datagrams: u64,
    at: Instant,
}

/// Tracks when each active connection last received a datagram, and the
/// probes in flight for the silent ones. Bounded by the active set.
#[derive(Default)]
pub(super) struct SilenceWatch {
    heard: BTreeMap<NodeId, Heard>,
    probes: JoinSet<(NodeId, usize, &'static [u8], bool)>,
    probing: BTreeMap<NodeId, usize>,
}

impl SilenceWatch {
    pub(super) fn retire_departed_and_schedule(
        &mut self,
        active: &mut BTreeMap<NodeId, ActiveConnection>,
        noncanonical_outbound: &mut BTreeSet<NodeId>,
        next_dial: &mut Instant,
        now: Instant,
    ) {
        if self.retire_departed(active) {
            noncanonical_outbound.retain(|peer| active.contains_key(peer));
            *next_dial = now;
        }
    }

    /// Starts a probe for each connection silent beyond the bound.
    pub(super) fn observe<'a>(&mut self, held: impl Iterator<Item = (&'a NodeId, &'a ActiveConnection)> + Clone) {
        let now = Instant::now();
        let peers = held.clone().map(|(peer, _)| *peer).collect::<BTreeSet<_>>();
        self.heard.retain(|peer, _| peers.contains(peer));
        for (peer, connection) in held {
            let id = connection.stable_id();
            let datagrams = connection.connection().stats().udp_rx.datagrams;
            let heard = self.heard.entry(*peer).or_insert(Heard {
                connection: id,
                datagrams,
                at: now,
            });
            if heard.connection != id || heard.datagrams != datagrams {
                *heard = Heard {
                    connection: id,
                    datagrams,
                    at: now,
                };
                continue;
            }
            if now.saturating_duration_since(heard.at) < SILENCE || self.probing.get(peer) == Some(&id) {
                continue;
            }
            self.probe(*peer, connection, b"path went silent");
        }
    }

    /// Probes each connection whose on-link network is gone from `networks`
    /// but whose global remote may still be reached, to retire it only if it
    /// does not answer.
    pub(super) fn probe_departed(
        &mut self,
        active: &BTreeMap<NodeId, ActiveConnection>,
        networks: &[InterfaceNetwork],
    ) {
        for (peer, connection) in active {
            if connection.left_link(networks) && connection.may_outlive_link() {
                self.probe(*peer, connection, LINK_LEFT);
            }
        }
    }

    /// Starts one probe, unless this connection already has one in flight.
    fn probe(&mut self, peer: NodeId, connection: &ActiveConnection, reason: &'static [u8]) {
        let id = connection.stable_id();
        if self.probing.insert(peer, id) == Some(id) {
            return;
        }
        let probed = connection.connection().clone();
        self.probes
            .spawn(async move { (peer, id, reason, liveness::is_live(&probed).await) });
    }

    /// Shortens the service loop's wait while a probe is in flight.
    pub(super) fn bound_wait(&self, wait: Duration) -> Duration {
        if self.probes.is_empty() {
            wait
        } else {
            wait.min(PROBE_REAP)
        }
    }

    /// Retires each probed connection that did not answer and is still the
    /// registered one. Returns whether any was retired.
    pub(super) fn retire_departed(&mut self, active: &mut BTreeMap<NodeId, ActiveConnection>) -> bool {
        let mut retired = false;
        for (peer, id, reason) in self.take_gone() {
            if active.get(&peer).is_some_and(|connection| connection.stable_id() == id)
                && let Some(connection) = active.remove(&peer)
            {
                connection.invalidate(reason);
                retired = true;
            }
        }
        retired
    }

    /// Takes the connections whose finished probe went unanswered, and why
    /// each was probed.
    pub(super) fn take_gone(&mut self) -> Vec<(NodeId, usize, &'static [u8])> {
        let mut gone = Vec::new();
        while let Some(finished) = self.probes.try_join_next() {
            let Ok((peer, id, reason, live)) = finished else {
                continue;
            };
            if self.probing.get(&peer) == Some(&id) {
                self.probing.remove(&peer);
            }
            if live {
                // It answered: restart the silence clock from now.
                self.heard.remove(&peer);
                continue;
            }
            gone.push((peer, id, reason));
        }
        gone
    }
}

#[cfg(test)]
mod tests {
    use super::SILENCE;

    #[test]
    fn silence_outlasts_two_keepalives() {
        let keepalive = std::time::Duration::from_secs(crate::transport::KEEP_ALIVE_SECONDS);
        assert!(SILENCE > keepalive * 2);
        assert!(SILENCE < std::time::Duration::from_secs(crate::transport::MAX_IDLE_SECONDS));
    }
}
