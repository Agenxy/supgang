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
        tokio::select! {
            changed = share.changed() => {
                if changed.is_err() {
                    std::future::pending::<()>().await;
                }
            }
            () = tokio::time::sleep(ANNOUNCE_INTERVAL) => {}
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

/// One fetched map and the session it came from.
pub(super) struct Fetched {
    signed: Option<SignedGangNameMap>,
}

/// Bounded, rate-limited fetches of announced newer maps.
pub(super) struct GangNameFetches {
    tasks: tokio::task::JoinSet<Fetched>,
    in_flight: HashMap<tokio::task::Id, NodeId>,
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
        if self.in_flight.values().any(|busy| *busy == peer)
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
        let connection = connection.clone();
        let handle = self.tasks.spawn(async move {
            let signed = tokio::time::timeout(FETCH_TIMEOUT, crate::sync::fetch_gang_names(&connection))
                .await
                .ok()
                .and_then(Result::ok)
                .flatten();
            Fetched { signed }
        });
        self.in_flight.insert(handle.id(), peer);
        true
    }

    /// Verifies and merges every completed fetch. A map that fails
    /// verification, equivocates, or rolls back is ignored and the local map
    /// stays; only a failure to persist stops the service.
    fn merge_ready(&mut self, local_state: &mut LocalState) -> Result<bool, ServiceError> {
        let mut changed = false;
        while let Some(result) = self.tasks.try_join_next_with_id() {
            let fetched = match result {
                Ok((id, fetched)) => {
                    self.in_flight.remove(&id);
                    fetched
                }
                Err(error) => {
                    self.in_flight.remove(&error.id());
                    continue;
                }
            };
            let Some(signed) = fetched.signed else {
                continue;
            };
            match local_state.merge_gang_names(signed) {
                Ok(merged) => changed |= merged,
                Err(error @ (StateError::Journal(_) | StateError::Storage(_) | StateError::ReadOnlySnapshot)) => {
                    return Err(error.into());
                }
                Err(_) => {}
            }
        }
        Ok(changed)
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
        self.merge_ready(local_state)?;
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
