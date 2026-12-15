use std::time::Duration;

use tokio::time::Instant;

use super::{
    guard::{ByteRate, FlowBudget, LAG_CLEAR_AFTER, LAG_TRIP_AFTER, LoadGuard, MAX_FLOWS_PER_REQUESTER, SHED_AFTER},
    wire::{self, Preface, RelayStatus, Reply},
};
use crate::ids::NodeId;

#[test]
fn prefaces_and_replies_are_fixed_and_versioned() {
    let open = Preface::Open {
        target: NodeId::from_bytes([2; 32]),
        flow_id: [7; 16],
    };
    let bytes = wire::encode_preface(&open);
    assert_eq!(bytes.get(..3), Some(&[0, 1, 1][..]));
    assert_eq!(wire::decode_preface(&bytes), Ok(open));
    let incoming = Preface::Incoming {
        source: NodeId::from_bytes([3; 32]),
        flow_id: [8; 16],
    };
    assert_eq!(wire::decode_preface(&wire::encode_preface(&incoming)), Ok(incoming));
    let mut future = bytes;
    if let Some(version) = future.get_mut(1) {
        *version = 2;
    }
    assert_eq!(wire::decode_preface(&future), Err(RelayStatus::UnsupportedVersion));

    let refused = Reply {
        status: RelayStatus::TargetRefused,
        detail: RelayStatus::AtCapacity,
    };
    assert_eq!(wire::decode_reply(wire::encode_reply(refused)), Ok(refused));
    assert_eq!(wire::decode_reply([0, 1, 200, 0]), Err(RelayStatus::UnsupportedVersion));
    for byte in 0..=10 {
        let status = RelayStatus::from_byte(byte).map(|status| status as u8);
        assert_eq!(status, Some(byte));
    }
    assert_eq!(RelayStatus::from_byte(11), None);
    assert_eq!(RelayStatus::DisabledLocally.code(), "relay_disabled_locally");
}

#[test]
fn a_full_flow_budget_refuses_with_a_capacity_code_and_frees_on_drop() -> Result<(), RelayStatus> {
    let budget = FlowBudget::new();
    let alice = NodeId::from_bytes([1; 32]);
    let bob = NodeId::from_bytes([2; 32]);
    let mut held = Vec::with_capacity(MAX_FLOWS_PER_REQUESTER + 1);
    for _ in 0..MAX_FLOWS_PER_REQUESTER {
        held.push(budget.admit(alice, 6)?);
    }
    // One requester cannot take the whole relay.
    assert_eq!(budget.admit(alice, 6).err(), Some(RelayStatus::AtCapacity));
    held.push(budget.admit(bob, 6)?);
    held.push(budget.admit(bob, 6)?);
    // The relay-wide budget from the grant is full.
    assert_eq!(budget.admit(bob, 6).err(), Some(RelayStatus::AtCapacity));
    assert_eq!(budget.active(), 6);
    assert!(RelayStatus::AtCapacity.is_retryable());
    assert_eq!(RelayStatus::AtCapacity.code(), "relay_at_capacity");
    held.truncate(5);
    assert_eq!(budget.active(), held.len());
    let _readmitted = budget.admit(bob, 6)?;
    Ok(())
}

#[test]
fn sustained_demand_above_the_byte_rate_sheds() {
    let start = Instant::now();
    let mut rate = ByteRate::new(100_000, start);
    let (granted, _) = rate.take(60_000, start);
    assert_eq!(granted, 60_000);
    let (granted, _) = rate.take(60_000, start);
    assert_eq!(granted, 40_000);
    let (granted, wait) = rate.take(10_000, start);
    assert_eq!(granted, 0);
    assert!(wait >= Duration::from_millis(1), "{wait:?}");
    assert!(!rate.is_shedding(start));

    // Demand keeps the bucket empty: every refill is consumed at once.
    let mut now = start;
    while now.saturating_duration_since(start) < SHED_AFTER {
        now += Duration::from_millis(500);
        let _ = rate.take(1_000_000, now);
    }
    assert!(rate.is_shedding(now));

    // Demand that fits lets the bucket refill, which ends shedding.
    now += Duration::from_secs(2);
    let (granted, _) = rate.take(1_000, now);
    assert_eq!(granted, 1_000);
    assert!(!rate.is_shedding(now));
}

#[test]
fn the_load_guard_trips_on_sustained_lag_and_clears_after_calm() {
    let start = Instant::now();
    let mut guard = LoadGuard::default();
    let lag = Duration::from_millis(250);
    assert!(!guard.record(lag, start));
    assert!(!guard.record(Duration::ZERO, start + Duration::from_secs(1)));
    // A brief spike does not trip it; sustained lag does.
    let mut now = start + Duration::from_secs(2);
    let lagging_from = now;
    while now.saturating_duration_since(lagging_from) < LAG_TRIP_AFTER {
        assert!(!guard.record(lag, now));
        now += Duration::from_millis(250);
    }
    assert!(guard.record(lag, now));
    // It stays tripped until calm lasts long enough.
    let calm_from = now + Duration::from_millis(250);
    now = calm_from;
    while now.saturating_duration_since(calm_from) < LAG_CLEAR_AFTER {
        assert!(guard.record(Duration::ZERO, now));
        now += Duration::from_secs(1);
    }
    assert!(!guard.record(Duration::ZERO, now));
    assert!(!guard.is_tripped());
}
