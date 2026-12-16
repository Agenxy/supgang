//! Relay bounds: the flow budget, the byte-rate bucket, and the load guard.
//!
//! These are separate from the tunnel budgets of ADR 0003: relaying never
//! consumes the per-peer tunnel cap the owner set for direct use.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use tokio::time::Instant;

use super::wire::RelayStatus;
use crate::ids::NodeId;

/// Relayed flows one requester may hold at one relay.
pub const MAX_FLOWS_PER_REQUESTER: usize = 4;
/// Relayed inbound flows a target accepts.
pub const MAX_INBOUND_RELAYED_FLOWS: usize = 4;
/// How long an empty bucket must persist before the relay sheds.
pub const SHED_AFTER: Duration = Duration::from_secs(10);
/// Timer lag above which the host is treated as starved.
pub const LAG_THRESHOLD: Duration = Duration::from_millis(100);
/// How long lag must persist before the load guard trips.
pub const LAG_TRIP_AFTER: Duration = Duration::from_secs(5);
/// How long lag must stay low before the load guard clears.
pub const LAG_CLEAR_AFTER: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
struct Counts {
    total: usize,
    by_requester: BTreeMap<NodeId, usize>,
}

/// Concurrent relayed-flow admission at one relay.
#[derive(Clone, Debug)]
pub struct FlowBudget {
    counts: Arc<Mutex<Counts>>,
}

/// One admitted flow; dropping it frees the slot.
#[derive(Debug)]
pub struct FlowPermit {
    counts: Arc<Mutex<Counts>>,
    requester: NodeId,
}

impl FlowBudget {
    /// An empty budget.
    #[must_use]
    pub fn new() -> Self {
        Self {
            counts: Arc::new(Mutex::new(Counts::default())),
        }
    }

    /// Admits one flow for `requester` under `max_flows` total.
    ///
    /// # Errors
    ///
    /// Returns `AtCapacity` when the total or per-requester budget is full.
    pub fn admit(&self, requester: NodeId, max_flows: usize) -> Result<FlowPermit, RelayStatus> {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let held = counts.by_requester.get(&requester).copied().unwrap_or(0);
        if counts.total >= max_flows || held >= MAX_FLOWS_PER_REQUESTER {
            return Err(RelayStatus::AtCapacity);
        }
        counts.total = counts.total.saturating_add(1);
        counts.by_requester.insert(requester, held.saturating_add(1));
        drop(counts);
        Ok(FlowPermit {
            counts: Arc::clone(&self.counts),
            requester,
        })
    }

    /// Admitted flows per requester.
    #[must_use]
    pub fn by_requester(&self) -> Vec<(NodeId, usize)> {
        self.counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_requester
            .iter()
            .map(|(node, flows)| (*node, *flows))
            .collect()
    }

    /// Flows currently admitted.
    #[must_use]
    pub fn active(&self) -> usize {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner).total
    }
}

impl Default for FlowBudget {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for FlowPermit {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        counts.total = counts.total.saturating_sub(1);
        if let Some(held) = counts.by_requester.get_mut(&self.requester) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                counts.by_requester.remove(&self.requester);
            }
        }
    }
}

/// One token bucket over both directions of every relayed flow.
#[derive(Debug)]
pub struct ByteRate {
    rate: u64,
    tokens: u64,
    refilled: Instant,
    empty_since: Option<Instant>,
}

impl ByteRate {
    /// A full bucket holding one second of `rate` bytes.
    #[must_use]
    pub fn new(rate: u64, now: Instant) -> Self {
        let rate = rate.max(1);
        Self {
            rate,
            tokens: rate,
            refilled: now,
            empty_since: None,
        }
    }

    /// Changes the rate, for a grant renewed with another limit, keeping at
    /// most one second of the new rate in the bucket.
    pub fn set_rate(&mut self, rate: u64) {
        self.rate = rate.max(1);
        self.tokens = self.tokens.min(self.rate);
    }

    /// The current rate in bytes per second.
    #[must_use]
    pub const fn rate(&self) -> u64 {
        self.rate
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.refilled);
        let earned =
            u64::try_from(elapsed.as_micros().saturating_mul(u128::from(self.rate)) / 1_000_000).unwrap_or(u64::MAX);
        if earned > 0 {
            self.tokens = self.tokens.saturating_add(earned).min(self.rate);
            self.refilled = now;
        }
    }

    /// Takes up to `wanted` bytes of allowance; returns how many were granted
    /// and, when none were, how long to wait before trying again.
    pub fn take(&mut self, wanted: u64, now: Instant) -> (u64, Duration) {
        self.refill(now);
        let granted = wanted.min(self.tokens);
        self.tokens = self.tokens.saturating_sub(granted);
        if self.tokens == 0 {
            self.empty_since.get_or_insert(now);
        } else {
            self.empty_since = None;
        }
        if granted > 0 {
            return (granted, Duration::ZERO);
        }
        let wait_micros = wanted.min(self.rate).saturating_mul(1_000_000) / self.rate;
        (0, Duration::from_micros(wait_micros.max(1_000)))
    }

    /// Whether demand has kept the bucket empty for [`SHED_AFTER`].
    #[must_use]
    pub fn is_shedding(&self, now: Instant) -> bool {
        self.empty_since
            .is_some_and(|since| now.saturating_duration_since(since) >= SHED_AFTER)
    }
}

/// Trips when this process's timers run late for a sustained period, a
/// portable, unprivileged sign that the host's CPU is starved.
#[derive(Debug, Default)]
pub struct LoadGuard {
    lagging_since: Option<Instant>,
    calm_since: Option<Instant>,
    tripped: bool,
}

impl LoadGuard {
    /// Records one timer-lag sample; returns whether the guard is tripped.
    pub fn record(&mut self, lag: Duration, now: Instant) -> bool {
        if lag > LAG_THRESHOLD {
            self.calm_since = None;
            let since = *self.lagging_since.get_or_insert(now);
            if now.saturating_duration_since(since) >= LAG_TRIP_AFTER {
                self.tripped = true;
            }
        } else {
            self.lagging_since = None;
            let since = *self.calm_since.get_or_insert(now);
            if now.saturating_duration_since(since) >= LAG_CLEAR_AFTER {
                self.tripped = false;
            }
        }
        self.tripped
    }

    /// Whether the relay must refuse and shed relayed flows.
    #[must_use]
    pub const fn is_tripped(&self) -> bool {
        self.tripped
    }
}
