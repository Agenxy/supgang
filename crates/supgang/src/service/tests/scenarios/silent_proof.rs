//! Leaving a network while the peer is still proving a connection made there.
//!
//! The peer keeps one candidate at a time until it is proved. A candidate
//! whose computer has left can never be proved, so it must not make the peer
//! refuse that computer's connections from its next network until the proof
//! times out.

use std::{net::Ipv4Addr, time::Duration};

use super::{
    super::super::test_controls::RecoveryEvent, Error, HomeGateway, Ipv6Policy, LAPTOP, ROAMING, SOLIS, SiteSpec,
    V4Access, assert_tunnel, connection, eventually, hotel_site, paired_at_home, publish_forward,
};
use crate::simnet::Nat44;

/// The laptop's address as Solis sees it from its second stop.
const AIRPORT: Ipv4Addr = Ipv4Addr::new(8, 8, 1, 1);

#[test]
fn a_candidate_whose_computer_left_does_not_refuse_its_next_connection() -> Result<(), Error> {
    let world = paired_at_home(
        HomeGateway {
            ipv4_forward: true,
            ipv6: Ipv6Policy::DefaultDeny,
        },
        108,
    )?;
    publish_forward(&world)?;
    let laptop = world.fleet.computer(LAPTOP)?;
    let solis = world.fleet.computer(SOLIS)?;
    let proofs = || -> Result<u64, Error> {
        Ok(world
            .fleet
            .recovery_events(SOLIS)?
            .get(RecoveryEvent::ProofStarted as usize)
            .copied()
            .unwrap_or_default())
    };

    // At the hotel, Solis starts to prove the laptop's connection and is
    // still doing so when the laptop leaves.
    world.fleet.hold_proofs(SOLIS, true)?;
    let before = proofs()?;
    let hotel = world.network.add_site(hotel_site())?;
    world.network.move_host(laptop.host, Some(hotel))?;
    eventually(ROAMING, || Ok((proofs()? > before).then_some(())))?
        .ok_or("Solis never began to prove the connection from the hotel")?;
    world.fleet.hold_proofs(SOLIS, false)?;

    let airport = world.network.add_site(SiteSpec {
        v4: Some(V4Access::Translated {
            public: AIRPORT,
            lan: Ipv4Addr::new(10, 40, 0, 0),
            nat: Nat44::symmetric(),
        }),
        v6: None,
    })?;
    world.network.move_host(laptop.host, Some(airport))?;
    eventually(ROAMING + Duration::from_secs(5), || {
        Ok(connection(solis, laptop.node)?.filter(|address| address.ip().to_canonical() == AIRPORT))
    })?
    .ok_or_else(|| format!("Solis refused the airport; {}", world.fleet.histories()))?;
    assert_tunnel(&world)
}
