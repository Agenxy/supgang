//! Deterministic simulator knobs for asymmetric local path observations.

use std::{
    cell::RefCell,
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use crate::ids::NodeId;

#[derive(Clone, Copy, Debug, Default)]
pub(super) enum OnLinkPreference {
    #[default]
    NotNeeded,
    Desired,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RecoverySnapshot {
    pub(super) cooldown_ms: Option<u64>,
    pub(super) on_link_preference: OnLinkPreference,
    pub(super) pending_replacement: bool,
    pub(super) recent_admission: bool,
    pub(super) outbound_in_flight: bool,
}

impl std::fmt::Display for RecoverySnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "cooldown_ms={:?} on_link_preference={:?} pending_replacement={} recent_admission={} outbound_in_flight={}",
            self.cooldown_ms,
            self.on_link_preference,
            self.pending_replacement,
            self.recent_admission,
            self.outbound_in_flight
        )
    }
}

#[derive(Default)]
pub(super) struct SimControls {
    pub(super) suppress_rtt_replacement: AtomicBool,
    pub(super) suppress_quality_dial: AtomicBool,
    pub(super) reject_duplicate: AtomicBool,
    /// Whether this computer dials no peer, so a session can only be one its
    /// peer opened: the fallback direction for the lower node ID.
    pub(super) hold_dials: AtomicBool,
    /// Whether a replacement this computer starts to prove stays unproved.
    pub(super) hold_proofs: AtomicBool,
    /// Whether this computer ignores the path class rule, as a release from
    /// before it does.
    pub(super) ignore_path_class: AtomicBool,
    pub(super) replacement_attempts: AtomicU64,
    pub(super) quality_dials: AtomicU64,
    pub(super) drain_limit_seconds: AtomicU64,
    /// How long a finished tunnel stream waits with nothing acknowledged;
    /// zero keeps the production limit.
    pub(super) acknowledgement_stall_seconds: AtomicU64,
    pub(super) interface_changes: AtomicU64,
    pub(super) recovery: Mutex<BTreeMap<NodeId, RecoverySnapshot>>,
    pub(super) recovery_events: [AtomicU64; RecoveryEvent::COUNT],
    /// One synchronous stall of the service loop thread, in milliseconds.
    pub(super) stall_loop_millis: AtomicU64,
    /// Whether the loop thread is inside a requested stall right now.
    pub(super) loop_stalled: AtomicBool,
    /// A peer the recovery round robin visits last, so a test can prove a
    /// newly known peer is dialled ahead of its turn, not by its luck.
    pub(super) dial_last: Mutex<Option<NodeId>>,
    /// A synchronous pause of the service loop after every forwarded control
    /// transaction, in milliseconds, so a test can widen the moment between
    /// one reply and the loop's next turn.
    pub(super) linger_after_control_millis: AtomicU64,
}

#[derive(Clone, Copy)]
#[repr(usize)]
pub(super) enum RecoveryEvent {
    EmptyCandidates,
    OnLinkDial,
    Authenticated,
    AuthenticationFailed,
    AdmissionRejected,
    ProofStarted,
    ProofSucceeded,
    ProofFailed,
    PathClassRejected,
}

impl RecoveryEvent {
    pub(super) const COUNT: usize = 9;
}

thread_local! {
    static ACTIVE: RefCell<Option<Arc<SimControls>>> = const { RefCell::new(None) };
}

pub(super) struct Guard(Option<Arc<SimControls>>);

pub(super) fn install(controls: Arc<SimControls>) -> Guard {
    Guard(ACTIVE.with(|active| active.replace(Some(controls))))
}

impl Drop for Guard {
    fn drop(&mut self) {
        ACTIVE.with(|active| {
            active.replace(self.0.take());
        });
    }
}

pub(super) fn suppress_rtt_replacement() -> bool {
    ACTIVE.with(|active| {
        active.borrow().as_ref().is_some_and(|controls| {
            controls.replacement_attempts.fetch_add(1, Ordering::Relaxed);
            controls.suppress_rtt_replacement.load(Ordering::Relaxed)
        })
    })
}

pub(super) fn suppress_quality_dial() -> bool {
    ACTIVE.with(|active| {
        active
            .borrow()
            .as_ref()
            .is_some_and(|controls| controls.suppress_quality_dial.load(Ordering::Relaxed))
    })
}

pub(super) fn note_quality_dial() {
    ACTIVE.with(|active| {
        if let Some(controls) = active.borrow().as_ref() {
            controls.quality_dials.fetch_add(1, Ordering::Relaxed);
        }
    });
}

/// Blocks the service loop's thread once, as a long journal write would.
pub(super) fn stall_loop_if_requested() {
    let Some(controls) = ACTIVE.with(|active| active.borrow().clone()) else {
        return;
    };
    let millis = controls.stall_loop_millis.swap(0, Ordering::AcqRel);
    if millis > 0 {
        controls.loop_stalled.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(millis));
        controls.loop_stalled.store(false, Ordering::Release);
    }
}

/// Pauses the loop thread after a forwarded control transaction when a test
/// asked for it; the root slot must already be free by then.
pub(super) fn linger_after_control() {
    let Some(controls) = ACTIVE.with(|active| active.borrow().clone()) else {
        return;
    };
    let millis = controls.linger_after_control_millis.load(Ordering::Acquire);
    if millis > 0 {
        std::thread::sleep(Duration::from_millis(millis));
    }
}

pub(super) fn note_interface_change() {
    ACTIVE.with(|active| {
        if let Some(controls) = active.borrow().as_ref() {
            controls.interface_changes.fetch_add(1, Ordering::Relaxed);
        }
    });
}

pub(super) fn note_recovery_event(event: RecoveryEvent) {
    ACTIVE.with(|active| {
        if let Some(controls) = active.borrow().as_ref()
            && let Some(counter) = controls.recovery_events.get(event as usize)
        {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    });
}

pub(super) fn record_recovery(
    active: &std::collections::BTreeMap<NodeId, super::active::ActiveConnection>,
    replacements: &std::collections::BTreeMap<NodeId, super::live_session::PendingReplacement>,
    quality: &super::path_quality::PathQualityWatch,
    outbound_in_flight: bool,
    now: tokio::time::Instant,
) {
    ACTIVE.with(|slot| {
        if let Some(controls) = slot.borrow().as_ref()
            && let Ok(mut snapshots) = controls.recovery.lock()
        {
            let networks = crate::network::interface_networks().unwrap_or_default();
            snapshots.clear();
            for peer in active.keys() {
                let (cooldown_ms, recent_admission) = quality.diagnostic(*peer, now);
                snapshots.insert(
                    *peer,
                    RecoverySnapshot {
                        cooldown_ms,
                        on_link_preference: if super::retry_schedule::wants_on_link_path(active, *peer, &networks) {
                            OnLinkPreference::Desired
                        } else {
                            OnLinkPreference::NotNeeded
                        },
                        pending_replacement: replacements.contains_key(peer),
                        recent_admission,
                        outbound_in_flight,
                    },
                );
            }
        }
    });
}

/// Orders the recovery round robin with the test's chosen peer last.
pub(super) fn round_robin_order(mut peers: Vec<NodeId>) -> Vec<NodeId> {
    let last = ACTIVE.with(|active| {
        active
            .borrow()
            .as_ref()
            .and_then(|controls| controls.dial_last.lock().ok().and_then(|last| *last))
    });
    if let Some(last) = last
        && let Some(position) = peers.iter().position(|peer| *peer == last)
    {
        let peer = peers.remove(position);
        peers.push(peer);
    }
    peers
}

pub(super) fn reject_duplicate() -> bool {
    ACTIVE.with(|active| {
        active
            .borrow()
            .as_ref()
            .is_some_and(|controls| controls.reject_duplicate.load(Ordering::Relaxed))
    })
}

pub(super) fn path_class_ignored() -> bool {
    ACTIVE.with(|active| {
        active
            .borrow()
            .as_ref()
            .is_some_and(|controls| controls.ignore_path_class.load(Ordering::Relaxed))
    })
}

pub(super) fn proofs_held() -> bool {
    ACTIVE.with(|active| {
        active
            .borrow()
            .as_ref()
            .is_some_and(|controls| controls.hold_proofs.load(Ordering::Relaxed))
    })
}

pub(super) fn dials_held() -> bool {
    ACTIVE.with(|active| {
        active
            .borrow()
            .as_ref()
            .is_some_and(|controls| controls.hold_dials.load(Ordering::Relaxed))
    })
}

pub(super) fn acknowledgement_stall(default: Duration) -> Duration {
    ACTIVE.with(|active| {
        active.borrow().as_ref().map_or(default, |controls| {
            let seconds = controls.acknowledgement_stall_seconds.load(Ordering::Relaxed);
            if seconds == 0 {
                default
            } else {
                Duration::from_secs(seconds)
            }
        })
    })
}

pub(super) fn drain_limit(default: Duration) -> Duration {
    ACTIVE.with(|active| {
        active.borrow().as_ref().map_or(default, |controls| {
            let seconds = controls.drain_limit_seconds.load(Ordering::Relaxed);
            if seconds == 0 {
                default
            } else {
                Duration::from_secs(seconds)
            }
        })
    })
}
