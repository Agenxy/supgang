//! The inner session through a relay splice (ADR 0016): the two end members
//! run the production dial, pinned TLS and device proof over virtual sockets
//! whose packets an in-process relay copies. An honest relay yields an
//! authenticated session; a relay that alters bytes or substitutes another
//! member yields none.

use std::{sync::Arc, time::Duration};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

use super::{Peer, dial_addresses};
use crate::{identity::RootIdentity, relay_flow::socket::RelaySocket, transport};

/// What the in-process relay does to packets travelling from the dialer.
#[derive(Clone, Copy)]
enum Relay {
    Honest,
    FlipLastByte,
}

/// Copies length-framed packets from `from` to `to`, altering them as told.
async fn relay_direction(
    mut from: tokio::io::ReadHalf<DuplexStream>,
    mut to: tokio::io::WriteHalf<DuplexStream>,
    relay: Relay,
) {
    let mut length = [0_u8; 2];
    loop {
        if from.read_exact(&mut length).await.is_err() {
            return;
        }
        let mut packet = vec![0_u8; usize::from(u16::from_be_bytes(length))];
        if from.read_exact(&mut packet).await.is_err() {
            return;
        }
        if matches!(relay, Relay::FlipLastByte)
            && let Some(last) = packet.last_mut()
        {
            *last ^= 0x01;
        }
        if to.write_all(&length).await.is_err() || to.write_all(&packet).await.is_err() {
            return;
        }
    }
}

/// Splices a dialer socket to a target socket through an in-process relay and
/// returns the address the dialer uses for the target.
fn splice(
    dialer: &Arc<RelaySocket>,
    target: &Arc<RelaySocket>,
    relay: Relay,
) -> Result<std::net::SocketAddr, Box<dyn std::error::Error>> {
    let (dialer_end, relay_dialer) = tokio::io::duplex(64 * 1024);
    let (target_end, relay_target) = tokio::io::duplex(64 * 1024);
    let (dialer_read, dialer_write) = tokio::io::split(dialer_end);
    let (target_read, target_write) = tokio::io::split(target_end);
    let relay_node = crate::ids::NodeId::from_bytes([0x52; 32]);
    let address = dialer.attach(dialer_read, dialer_write, relay_node, ())?;
    target.attach(target_read, target_write, relay_node, ())?;
    assert_eq!(dialer.relay_for(address), Some(relay_node));
    let (from_dialer, to_dialer) = tokio::io::split(relay_dialer);
    let (from_target, to_target) = tokio::io::split(relay_target);
    tokio::spawn(relay_direction(from_dialer, to_target, relay));
    tokio::spawn(relay_direction(from_target, to_dialer, Relay::Honest));
    Ok(address)
}

#[test]
fn members_authenticate_end_to_end_through_an_honest_relay() -> Result<(), Box<dyn std::error::Error>> {
    transport::build_runtime()?.block_on(async {
        let root = RootIdentity::generate()?;
        let key = root.verifying_key();
        let dialer_socket = RelaySocket::new();
        let target_socket = RelaySocket::new();
        let dialer = Peer::new(&root, 1, dialer_socket.clone())?;
        let target = Peer::new(&root, 2, target_socket.clone())?;
        let address = splice(&dialer_socket, &target_socket, Relay::Honest)?;
        assert!(crate::relay_flow::socket::is_flow_address(address));
        let dialer_auth = dialer.authentication(&key);
        let targets = [address];
        let (outbound, inbound) = tokio::time::timeout(Duration::from_secs(12), async {
            tokio::join!(
                dial_addresses(&dialer.endpoint, &dialer_auth, &target.contact, &targets),
                target.accept(&key)
            )
        })
        .await?;
        let (exchange, connection) = outbound.ok_or("the relayed dial did not authenticate")?;
        assert_eq!(exchange.peer, target.device.node_id());
        let inbound = inbound?;
        let (mut send, mut receive) = connection.open_bi().await?;
        send.write_all(b"through the relay").await?;
        send.finish()?;
        let (mut reply, mut request) = inbound.accept_bi().await?;
        let received = request.read_to_end(64).await?;
        reply.write_all(&received).await?;
        reply.finish()?;
        assert_eq!(receive.read_to_end(64).await?, b"through the relay");
        dialer.endpoint.close(0_u8.into(), b"test complete");
        target.endpoint.close(0_u8.into(), b"test complete");
        Ok(())
    })
}

#[test]
fn a_relay_that_alters_packets_yields_no_session() -> Result<(), Box<dyn std::error::Error>> {
    transport::build_runtime()?.block_on(async {
        let root = RootIdentity::generate()?;
        let key = root.verifying_key();
        let dialer_socket = RelaySocket::new();
        let target_socket = RelaySocket::new();
        let dialer = Peer::new(&root, 1, dialer_socket.clone())?;
        let target = Peer::new(&root, 2, target_socket.clone())?;
        let address = splice(&dialer_socket, &target_socket, Relay::FlipLastByte)?;
        let dialer_auth = dialer.authentication(&key);
        let targets = [address];
        let outcome = tokio::time::timeout(
            Duration::from_secs(8),
            dial_addresses(&dialer.endpoint, &dialer_auth, &target.contact, &targets),
        )
        .await;
        assert!(!matches!(outcome, Ok(Some(_))), "an altered relay path authenticated");
        let accepted = tokio::time::timeout(Duration::from_millis(500), target.accept(&key)).await;
        assert!(!matches!(accepted, Ok(Ok(_))), "the target accepted an altered session");
        dialer.endpoint.close(0_u8.into(), b"test complete");
        target.endpoint.close(0_u8.into(), b"test complete");
        Ok(())
    })
}

#[test]
fn a_relay_that_substitutes_another_member_yields_no_session() -> Result<(), Box<dyn std::error::Error>> {
    transport::build_runtime()?.block_on(async {
        let root = RootIdentity::generate()?;
        let key = root.verifying_key();
        let dialer_socket = RelaySocket::new();
        let target_socket = RelaySocket::new();
        let impostor_socket = RelaySocket::new();
        let dialer = Peer::new(&root, 1, dialer_socket.clone())?;
        let target = Peer::new(&root, 2, target_socket)?;
        // A genuine member, but not the one the dialer asked for.
        let impostor = Peer::new(&root, 3, impostor_socket.clone())?;
        let address = splice(&dialer_socket, &impostor_socket, Relay::Honest)?;
        let dialer_auth = dialer.authentication(&key);
        let targets = [address];
        let (outcome, accepted) = tokio::time::timeout(Duration::from_secs(12), async {
            tokio::join!(
                dial_addresses(&dialer.endpoint, &dialer_auth, &target.contact, &targets),
                tokio::time::timeout(Duration::from_secs(6), impostor.accept(&key)),
            )
        })
        .await?;
        assert!(outcome.is_none(), "the dialer authenticated a substituted member");
        assert!(!matches!(accepted, Ok(Ok(_))), "the substitute completed a session");
        dialer.endpoint.close(0_u8.into(), b"test complete");
        target.endpoint.close(0_u8.into(), b"test complete");
        impostor.endpoint.close(0_u8.into(), b"test complete");
        Ok(())
    })
}
