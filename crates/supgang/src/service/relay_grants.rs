//! Held relay-grant list, its sync over authenticated sessions, and owner
//! changes through the local socket (ADR 0016).
//!
//! Sync never closes a session: a malformed announcement, a failed pull, or a
//! list that fails verification is dropped, because closing a valid session on
//! bad advisory input would make version skew a denial primitive.

use std::{
    io::Write as _,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use ed25519_dalek::VerifyingKey;
use quinn::{Connection, RecvStream, SendStream};

use super::PeerEvent;
use crate::{
    control::ControlReply,
    ids::NodeId,
    peer_stream::{self, StreamKind},
    relay_grant::{
        self, GrantChange, MergeOutcome, SignedRelayGrants, store,
        wire::{self, Announcement},
    },
    state::LocalState,
};

/// How often a session re-announces an unchanged held list.
const ANNOUNCE_INTERVAL: Duration = Duration::from_mins(1);
/// Minimum spacing between pulls on one session.
const PULL_INTERVAL: Duration = Duration::from_secs(10);
/// Deadline for one pull or one served reply.
pub(super) const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

/// The held list, shared read-only with every peer actor.
pub(super) type HeldGrants = Option<Arc<SignedRelayGrants>>;

/// Owner of the held list for one running service.
pub(super) struct RelayGrantRuntime {
    sender: tokio::sync::watch::Sender<HeldGrants>,
}

impl RelayGrantRuntime {
    /// Loads the held list. A list that fails verification is not trusted:
    /// the service starts with none and says so once.
    pub(super) fn load(state_directory: &Path, root_key: &VerifyingKey) -> Self {
        let held = match store::load(state_directory, root_key) {
            Ok(held) => held.map(Arc::new),
            Err(message) => {
                let _written = writeln!(
                    std::io::stderr(),
                    "supgang: ignoring held relay grants that failed verification: {message}"
                );
                None
            }
        };
        let (sender, _receiver) = tokio::sync::watch::channel(held);
        Self { sender }
    }

    pub(super) fn subscribe(&self) -> tokio::sync::watch::Receiver<HeldGrants> {
        self.sender.subscribe()
    }

    pub(super) fn held(&self) -> HeldGrants {
        self.sender.borrow().clone()
    }

    /// Verifies and, when newer, persists and publishes a received list.
    /// Returns whether the held list changed.
    pub(super) fn merge(
        &self,
        state_directory: &Path,
        root_key: &VerifyingKey,
        peer: NodeId,
        incoming: SignedRelayGrants,
    ) -> bool {
        let held = self.held();
        match relay_grant::merge_decision(held.as_deref(), &incoming, root_key) {
            Ok(MergeOutcome::Replace) => self.commit(state_directory, root_key, incoming).is_ok(),
            Ok(MergeOutcome::Unchanged | MergeOutcome::Stale) => false,
            Err(error) => {
                let _written = writeln!(
                    std::io::stderr(),
                    "supgang: refused relay grants offered by {peer}: {error}"
                );
                false
            }
        }
    }

    fn commit(&self, state_directory: &Path, root_key: &VerifyingKey, signed: SignedRelayGrants) -> Result<(), String> {
        store::save(state_directory, root_key, &signed)?;
        self.sender.send_replace(Some(Arc::new(signed)));
        Ok(())
    }

    /// Issues one owner change with the local hive root and publishes it.
    pub(super) fn change_from_control(
        &self,
        state_directory: &Path,
        local_state: &LocalState,
        change: GrantChange,
        now: u64,
    ) -> ControlReply {
        let Some(root) = local_state.identity().root.as_ref() else {
            return ControlReply::error("this computer does not hold hive admission authority".to_owned());
        };
        if let GrantChange::Grant(grant) = change
            && let Err(message) = crate::cli_relay::grantable(local_state, &grant, now)
        {
            return ControlReply::error(message.to_owned());
        }
        let held = self.held();
        let issued = match relay_grant::issue(held.as_deref(), root, change, now) {
            Ok(issued) => issued,
            Err(error) => return ControlReply::error(error.to_string()),
        };
        let serial = issued.signed.as_ref().map_or(0, |signed| signed.list.serial);
        if issued.changed
            && let Some(signed) = issued.signed
            && let Err(message) = self.commit(state_directory, &local_state.identity().root_verifying_key, signed)
        {
            return ControlReply::error(message);
        }
        ControlReply::RelayGrants {
            serial,
            changed: issued.changed,
        }
    }
}

/// Announces the held list on admission, on change, and every minute, and
/// pulls a newer list from a peer that announces one. The first announcement
/// also marks the peer as a runtime that accepts relay streams. Never returns
/// while the connection is open, and never closes it.
pub(super) async fn sync_loop(
    connection: Connection,
    peer: NodeId,
    mut held: tokio::sync::watch::Receiver<HeldGrants>,
    mut announcements: tokio::sync::mpsc::Receiver<Announcement>,
    (events, relay_capable): (tokio::sync::mpsc::Sender<PeerEvent>, Arc<AtomicBool>),
) {
    let connection_id = connection.stable_id();
    let mut next_pull = tokio::time::Instant::now();
    let mut next_announce = tokio::time::Instant::now() + ANNOUNCE_INTERVAL;
    // Highest serial the peer announced that this side has not yet tried to
    // pull. A rate-limited announcement is deferred, never dropped.
    let mut wanted = 0_u64;
    let mut held_open = true;
    announce(&connection, held.borrow().as_deref());
    loop {
        let have = held.borrow().as_ref().map_or(0, |signed| signed.list.serial);
        tokio::select! {
            () = tokio::time::sleep_until(next_announce) => {
                next_announce = tokio::time::Instant::now() + ANNOUNCE_INTERVAL;
                announce(&connection, held.borrow().as_deref());
            }
            changed = held.changed(), if held_open => {
                if changed.is_ok() {
                    announce(&connection, held.borrow().as_deref());
                } else {
                    held_open = false;
                }
            }
            received = announcements.recv() => {
                let Some(announcement) = received else {
                    std::future::pending::<()>().await;
                    return;
                };
                relay_capable.store(true, Ordering::Release);
                wanted = wanted.max(announcement.serial);
            }
            () = tokio::time::sleep_until(next_pull), if wanted > have => {
                next_pull = tokio::time::Instant::now() + PULL_INTERVAL;
                // Forget the announcement whatever the pull returns; the peer
                // announces again within a minute if this side still lags.
                wanted = have;
                if let Some(signed) = pull(&connection, have).await
                    && events
                        .send(PeerEvent::RelayGrants {
                            peer,
                            connection_id,
                            grants: Box::new(signed),
                        })
                        .await
                        .is_err()
                {
                    std::future::pending::<()>().await;
                }
            }
        }
        if connection.close_reason().is_some() {
            std::future::pending::<()>().await;
        }
    }
}

/// Runs [`sync_loop`] when the service holds a grant runtime; a test actor
/// without one never syncs.
pub(super) async fn sync_if_held(
    connection: Connection,
    peer: NodeId,
    held: Option<tokio::sync::watch::Receiver<HeldGrants>>,
    announcements: tokio::sync::mpsc::Receiver<Announcement>,
    events: (tokio::sync::mpsc::Sender<PeerEvent>, Arc<AtomicBool>),
) {
    match held {
        Some(held) => sync_loop(connection, peer, held, announcements, events).await,
        None => std::future::pending().await,
    }
}

fn announce(connection: &Connection, held: Option<&SignedRelayGrants>) {
    if let Ok(announcement) = Announcement::for_held(held)
        && let Ok(frame) = wire::encode_announcement(&announcement)
    {
        let _sent = connection.send_datagram(frame.into());
    }
}

async fn pull(connection: &Connection, have: u64) -> Option<SignedRelayGrants> {
    tokio::time::timeout(EXCHANGE_TIMEOUT, async {
        let (mut send, mut receive) = peer_stream::open(connection, StreamKind::RelayGrants).await.ok()?;
        wire::pull(&mut send, &mut receive, have).await.ok().flatten()
    })
    .await
    .ok()
    .flatten()
}

/// Answers one pull from a peer within a fixed deadline.
pub(super) async fn serve(mut send: SendStream, mut receive: RecvStream, held: HeldGrants) {
    let _served = tokio::time::timeout(EXCHANGE_TIMEOUT, wire::serve(&mut send, &mut receive, held.as_deref())).await;
}

#[cfg(test)]
mod tests;
