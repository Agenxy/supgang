//! Leaving a network while the peer is still proving a connection made there.
//!
//! The peer keeps one candidate at a time until it is proved. A candidate
//! whose computer has left can never be proved, so it must not make the peer
//! refuse that computer's connections from its next network until the proof
//! times out.

use super::{
    super::super::test_controls::RecoveryEvent, Error, HOME_PUBLIC, HomeGateway, Ipv6Policy, LAPTOP, ROAMING, SOLIS,
    assert_tunnel, connection, eventually, hotel_site, paired_at_home, publish_forward,
};

#[test]
fn a_candidate_whose_computer_left_does_not_refuse_its_next_connection() -> Result<(), Error> {
    let mut world = paired_at_home(
        HomeGateway {
            ipv4_forward: true,
            ipv6: Ipv6Policy::DefaultDeny,
        },
        108,
    )?;
    publish_forward(&world)?;
    let proofs = |fleet: &super::Fleet| -> Result<u64, Error> {
        Ok(fleet
            .recovery_events(SOLIS)?
            .get(RecoveryEvent::ProofStarted as usize)
            .copied()
            .unwrap_or_default())
    };

    // The laptop restarts without a word, so Solis still holds its old
    // session and starts to prove the new one, on the home LAN.
    world.fleet.hold_proofs(SOLIS, true)?;
    let before = proofs(&world.fleet)?;
    world.fleet.stop(LAPTOP)?;
    world.fleet.start(LAPTOP)?;
    eventually(ROAMING, || Ok((proofs(&world.fleet)? > before).then_some(())))?
        .ok_or("Solis never began to prove the restarted laptop's connection")?;
    world.fleet.hold_proofs(SOLIS, false)?;

    // The laptop leaves. Nothing it sends can reach Solis's LAN address from
    // the hotel, so that candidate falls silent and is never closed.
    let laptop = world.fleet.computer(LAPTOP)?;
    let solis = world.fleet.computer(SOLIS)?;
    let hotel = world.network.add_site(hotel_site())?;
    world.network.move_host(laptop.host, Some(hotel))?;
    eventually(ROAMING, || {
        Ok(connection(laptop, solis.node)?
            .filter(|address| address.ip().to_canonical() == HOME_PUBLIC)
            .and(connection(solis, laptop.node)?)
            .filter(|address| address.ip().to_canonical() == super::HOTEL_PUBLIC))
    })?
    .ok_or_else(|| format!("Solis refused the hotel; {}", world.fleet.histories()))?;
    assert_tunnel(&world)
}
