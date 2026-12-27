//! Propagation of the root-signed gang-name map between running members.
//!
//! A member announces its map serial in a small datagram on every live
//! session, once on connect, whenever the map changes, and periodically. A
//! member holding an older map fetches the newer one over a typed stream from
//! the peer that announced it, verifies it against the hive root, and merges
//! it. An older member ignores the datagram and is never sent the stream.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Duration,
};

use quinn::{Connection, SendStream};

use super::ServiceError;
use crate::{
    gang_name::{SignedGangNameMap, encode_signed_gang_names},
    ids::NodeId,
    state::{LocalState, StateError},
};

/// Periodic re-announcement on a live session, for a member that missed one.
const ANNOUNCE_INTERVAL: Duration = Duration::from_mins(5);
/// Least time between two announcements on one session. A peer ignores one
/// that follows another within a second (`rendezvous::listener`), so a change
/// made right after another waits; the next periodic one is minutes away.
const ANNOUNCE_GAP: Duration = Duration::from_millis(1_500);
/// Whole-fetch bound, including stream setup.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound for answering one fetch.
const SERVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Most fetches in flight at once across all peers.
const MAX_FETCHES: usize = 4;
/// Least time between two fetches from one peer.
const PEER_FETCH_INTERVAL: Duration = Duration::from_secs(2);

/// The canonical encoded map a member serves and announces.
#[derive(Debug, Eq, PartialEq)]
pub(super) struct SharedGangNames {
    pub(super) serial: u64,
    pub(super) encoded: Vec<u8>,
}

/// This member's current map, or `None` before the owner assigned any name.
pub(super) type GangNameShare = Option<Arc<SharedGangNames>>;

/// Creates the shared channel from the verified local state.
pub(super) fn channel(local_state: &LocalState) -> Arc<tokio::sync::watch::Sender<GangNameShare>> {
    Arc::new(tokio::sync::watch::channel(share(local_state)).0)
}

fn share(local_state: &LocalState) -> GangNameShare {
    let signed = local_state.gang_names()?;
    let encoded = encode_signed_gang_names(signed).ok()?;
    Some(Arc::new(SharedGangNames {
        serial: signed.map.serial,
        encoded,
    }))
}

/// Publishes the local map to every session once its serial changes.
pub(super) fn publish(sender: &tokio::sync::watch::Sender<GangNameShare>, local_state: &LocalState) {
    let serial = local_state.gang_names().map(|signed| signed.map.serial);
    if sender.borrow().as_ref().map(|shared| shared.serial) != serial {
        sender.send_replace(share(local_state));
    }
}

/// Announces the local serial on one session. Never returns, and ignores
/// send failures, so propagation can never end an authenticated session.
pub(super) async fn announce_loop(connection: Connection, share: Option<tokio::sync::watch::Receiver<GangNameShare>>) {
    let Some(mut share) = share else {
        return std::future::pending().await;
    };
    loop {
        let serial = share.borrow_and_update().as_ref().map(|shared| shared.serial);
        if let Some(serial) = serial {
            let _sent = crate::sync::send_gang_announce(&connection, serial);
        }
        let sent = tokio::time::Instant::now();
        tokio::select! {
            changed = share.changed() => {
                if changed.is_err() {
                    std::future::pending::<()>().await;
                }
            }
            () = tokio::time::sleep(ANNOUNCE_INTERVAL) => {}
        }
        if serial.is_some() {
            tokio::time::sleep_until(sent + ANNOUNCE_GAP).await;
        }
        if connection.close_reason().is_some() {
            std::future::pending::<()>().await;
        }
    }
}

/// Answers one accepted fetch with the current map.
pub(super) fn spawn_serve(
    tasks: &mut tokio::task::JoinSet<()>,
    mut send: SendStream,
    share: Option<&tokio::sync::watch::Sender<GangNameShare>>,
) {
    let current = share.and_then(|sender| sender.borrow().clone());
    tasks.spawn(async move {
        let encoded = current.as_ref().map(|shared| shared.encoded.as_slice());
        let _served = tokio::time::timeout(SERVE_TIMEOUT, crate::sync::serve_gang_names(&mut send, encoded)).await;
    });
}

/// One finished fetch: the peer's map, or `None` if it did not arrive.
struct Fetched {
    signed: Option<SignedGangNameMap>,
}

/// What a fetch in flight is for, and the session it uses.
struct Wanted {
    peer: NodeId,
    serial: u64,
    connection: usize,
}

/// Bounded, rate-limited fetches of announced newer maps.
pub(super) struct GangNameFetches {
    tasks: tokio::task::JoinSet<Fetched>,
    in_flight: HashMap<tokio::task::Id, Wanted>,
    last: BTreeMap<NodeId, tokio::time::Instant>,
    /// Newer serials announced while a fetch from that peer was busy or rate
    /// limited, retried on a later service turn rather than dropped until the
    /// peer's next periodic announcement. At most one per hive member.
    deferred: BTreeMap<NodeId, u64>,
}

impl GangNameFetches {
    pub(super) fn new() -> Self {
        Self {
            tasks: tokio::task::JoinSet::new(),
            in_flight: HashMap::new(),
            last: BTreeMap::new(),
            deferred: BTreeMap::new(),
        }
    }

    /// Handles one announcement; `current` is the session it arrived on,
    /// or `None` when that session was already replaced.
    pub(super) fn on_announce(
        &mut self,
        current: Option<&super::ActiveConnection>,
        peer: NodeId,
        serial: u64,
        local_state: &LocalState,
    ) {
        if let Some(connection) = current {
            let local = local_state.gang_names().map(|signed| signed.map.serial);
            self.request(
                peer,
                connection.connection(),
                serial,
                local,
                tokio::time::Instant::now(),
            );
        }
    }

    /// Fetches from `peer` when it announced a newer serial than the local
    /// one and the per-peer and global budgets allow.
    pub(super) fn request(
        &mut self,
        peer: NodeId,
        connection: &Connection,
        announced: u64,
        local: Option<u64>,
        now: tokio::time::Instant,
    ) -> bool {
        if local.is_some_and(|local| announced <= local) {
            self.deferred.remove(&peer);
            return false;
        }
        if self.in_flight.values().any(|busy| busy.peer == peer)
            || self.in_flight.len() >= MAX_FETCHES
            || self
                .last
                .get(&peer)
                .is_some_and(|last| now.saturating_duration_since(*last) < PEER_FETCH_INTERVAL)
        {
            if self.deferred.contains_key(&peer) || self.deferred.len() < crate::state::MAX_HIVE_MEMBERS {
                let wanted = self.deferred.entry(peer).or_insert(announced);
                *wanted = (*wanted).max(announced);
            }
            return false;
        }
        self.deferred.remove(&peer);
        if self.last.len() >= crate::state::MAX_HIVE_MEMBERS {
            self.last
                .retain(|_, last| now.saturating_duration_since(*last) < PEER_FETCH_INTERVAL);
        }
        self.last.insert(peer, now);
        let used = connection.stable_id();
        let connection = connection.clone();
        let handle = self.tasks.spawn(async move {
            let signed = tokio::time::timeout(FETCH_TIMEOUT, crate::sync::fetch_gang_names(&connection))
                .await
                .ok()
                .and_then(Result::ok)
                .flatten();
            Fetched { signed }
        });
        let wanted = Wanted {
            peer,
            serial: announced,
            connection: used,
        };
        self.in_flight.insert(handle.id(), wanted);
        true
    }

    /// Verifies and merges every completed fetch. A map that fails
    /// verification, equivocates, or rolls back is ignored and the local map
    /// stays; only a failure to persist stops the service.
    ///
    /// A fetch that failed on a session the peer has since replaced is asked
    /// for again on its current one: the peer may have announced there while
    /// this fetch was still busy, and would not again for minutes. Each retry
    /// needs another replaced session, so a peer that cannot answer is not
    /// asked in a loop.
    fn merge_ready(
        &mut self,
        local_state: &mut LocalState,
        active: &BTreeMap<NodeId, super::ActiveConnection>,
    ) -> Result<(), ServiceError> {
        while let Some(result) = self.tasks.try_join_next_with_id() {
            let (id, signed) = match result {
                Ok((id, fetched)) => (id, fetched.signed),
                Err(error) => (error.id(), None),
            };
            let wanted = self.in_flight.remove(&id);
            let Some(signed) = signed else {
                if let Some(wanted) = wanted
                    && active
                        .get(&wanted.peer)
                        .is_some_and(|current| current.stable_id() != wanted.connection)
                {
                    let serial = self.deferred.entry(wanted.peer).or_insert(wanted.serial);
                    *serial = (*serial).max(wanted.serial);
                }
                continue;
            };
            match local_state.merge_gang_names(signed) {
                Ok(_changed) => {}
                Err(error @ (StateError::Journal(_) | StateError::Storage(_) | StateError::ReadOnlySnapshot)) => {
                    return Err(error.into());
                }
                Err(_) => {}
            }
        }
        Ok(())
    }

    /// Runs after each batch of peer events: merges finished fetches, retries
    /// deferred announcements on their current session, and republishes the
    /// local map to the announce loops.
    pub(super) fn after_events(
        &mut self,
        local_state: &mut LocalState,
        active: &BTreeMap<NodeId, super::ActiveConnection>,
        share: &tokio::sync::watch::Sender<GangNameShare>,
    ) -> Result<(), ServiceError> {
        self.merge_ready(local_state, active)?;
        let local_serial = local_state.gang_names().map(|signed| signed.map.serial);
        let deferred: Vec<(NodeId, u64)> = self.deferred.iter().map(|(peer, serial)| (*peer, *serial)).collect();
        for (peer, serial) in deferred {
            match active.get(&peer) {
                Some(connection) => {
                    self.request(
                        peer,
                        connection.connection(),
                        serial,
                        local_serial,
                        tokio::time::Instant::now(),
                    );
                }
                None => {
                    self.deferred.remove(&peer);
                }
            }
        }
        publish(share, local_state);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

    use super::{super::live_session::session_tests::connection_pair, GangNameFetches, channel};
    use crate::{
        ids::NodeId,
        record::Capabilities,
        service::active::{ActiveConnection, SessionAuthorization},
        transport::{self, TransportIdentity},
    };

    #[test]
    fn a_fetch_lost_with_its_session_is_asked_for_on_the_next_one() -> Result<(), Box<dyn std::error::Error>> {
        transport::build_runtime()?.block_on(async {
            let temporary = crate::storage::test_tempdir()?;
            let mut local = crate::state::initialize(temporary.path().join("state"))?;
            let share = channel(&local);
            let identity = TransportIdentity::generate()?;
            let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
            let server = quinn::Endpoint::server(identity.server_config()?, loopback)?;
            let client = quinn::Endpoint::server(identity.server_config()?, loopback)?;
            let peer = NodeId::from_bytes([7; 32]);
            let (old, _old_remote) = connection_pair(&server, &client, identity.key_id()).await?;
            let (new, _new_remote) = connection_pair(&server, &client, identity.key_id()).await?;
            let authorization = SessionAuthorization::new(60, 1).ok_or("expired")?;
            let replacement = new.stable_id();
            old.close(0_u8.into(), b"session replaced");
            for (current, asked_again) in [(old.clone(), false), (new, true)] {
                let mut fetches = GangNameFetches::new();
                let earlier = tokio::time::Instant::now() - 2 * super::PEER_FETCH_INTERVAL;
                assert!(fetches.request(peer, &old, 2, Some(1), earlier));
                let current = ActiveConnection::new(current, authorization.clone(), Capabilities::NONE);
                let active = BTreeMap::from([(peer, current)]);
                let on_replacement = |fetches: &GangNameFetches| {
                    let mut wanted = fetches.in_flight.values();
                    wanted.any(|wanted| wanted.connection == replacement && wanted.serial == 2)
                };
                while !fetches.in_flight.is_empty() && !on_replacement(&fetches) {
                    fetches.after_events(&mut local, &active, &share)?;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(on_replacement(&fetches), asked_again);
            }
            Ok(())
        })
    }
}
