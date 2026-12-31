//! The liveness probe against real QUIC over the simulated network: a
//! connection whose peer still answers is live, and one whose peer has left
//! the network is judged gone within the probe's bounded window.

use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};

use super::{Peer, RootIdentity, dial_addresses, transport};
use crate::simnet::{Network, SimSocket, SiteSpec, V4Access};

/// A simulated socket that reports its host's address, so a test contact
/// carries a usable candidate rather than the wildcard bind address.
#[derive(Debug)]
struct Addressed {
    inner: Arc<SimSocket>,
    address: SocketAddr,
}

impl AsyncUdpSocket for Addressed {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // An IPv4 socket sees plain IPv4 addresses, not their mapped form.
        let polled = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(count)) = &polled {
            for metadata in meta.iter_mut().take(*count) {
                metadata.addr = SocketAddr::new(metadata.addr.ip().to_canonical(), metadata.addr.port());
                metadata.dst_ip = metadata.dst_ip.map(|ip| ip.to_canonical());
            }
        }
        polled
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }
}

/// Two connected computers, of which the second can leave the network.
struct Pair {
    network: Arc<Network>,
    second_host: crate::simnet::HostId,
    first: Peer,
    second: Peer,
    /// The first computer's end, and the second's.
    connection: quinn::Connection,
    _inbound: quinn::Connection,
}

async fn connected_pair(seed: u64) -> Result<Pair, Box<dyn std::error::Error>> {
    let network = Network::new(seed);
    let site = network.add_site(SiteSpec {
        v4: Some(V4Access::Public {
            first: Ipv4Addr::new(9, 9, 9, 10),
        }),
        v6: None,
    })?;
    let first_host = network.add_host(Some(site))?;
    let second_host = network.add_host(Some(site))?;
    let second_address = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 11)), 44_330);
    let root = RootIdentity::generate()?;
    let key = root.verifying_key();
    let first = Peer::new(
        &root,
        1,
        Arc::new(Addressed {
            inner: network.bind(first_host, 44_330)?,
            address: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 10)), 44_330),
        }),
    )?;
    let second = Peer::new(
        &root,
        2,
        Arc::new(Addressed {
            inner: network.bind(second_host, 44_330)?,
            address: second_address,
        }),
    )?;
    let authentication = first.authentication(&key);
    let targets = [second_address];
    let (dialed, accepted) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(
            dial_addresses(&first.endpoint, &authentication, &second.contact, &targets),
            second.accept(&key),
        )
    })
    .await?;
    let (_, connection) = dialed.ok_or("dial failed")?;
    let inbound = accepted?;
    Ok(Pair {
        network,
        second_host,
        first,
        second,
        connection,
        _inbound: inbound,
    })
}

#[test]
fn a_peer_that_left_the_network_is_judged_gone_and_a_present_one_is_not() -> Result<(), Box<dyn std::error::Error>> {
    transport::build_runtime()?.block_on(async {
        let pair = connected_pair(31).await?;
        assert!(crate::service::liveness::is_live(&pair.connection).await);

        pair.network.move_host(pair.second_host, None)?;
        let started = tokio::time::Instant::now();
        assert!(!crate::service::liveness::is_live(&pair.connection).await);
        assert!(
            started.elapsed() <= Duration::from_secs(6),
            "probe took {:?}",
            started.elapsed()
        );

        pair.first.endpoint.close(0_u8.into(), b"test complete");
        pair.second.endpoint.close(0_u8.into(), b"test complete");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

/// A tunnel still draining from a replaced session must learn that its peer
/// vanished about as soon as one on the current session does.
#[test]
fn a_draining_tunnel_ends_soon_after_its_peer_vanishes() -> Result<(), Box<dyn std::error::Error>> {
    transport::build_runtime()?.block_on(async {
        let temporary = crate::storage::test_tempdir()?;
        let state = crate::state::initialize(temporary.path().join("state"))?;
        let pair = connected_pair(32).await?;
        let peer = pair.second.device.node_id();
        let authorization = crate::service::active::SessionAuthorization::new(60, 1).ok_or("expired")?;
        let held = crate::service::active::ActiveConnection::new(
            pair.connection.clone(),
            authorization,
            crate::record::Capabilities::NONE,
        );
        let _tunnel = Arc::clone(&held.tunnel_admission).try_acquire_owned()?;
        let mut draining = crate::service::draining::DrainingConnections::default();
        draining.begin(peer, held, 0, tokio::time::Instant::now());
        draining.reap(state.revocations(), tokio::time::Instant::now());
        assert!(draining.contains(peer));

        pair.network.move_host(pair.second_host, None)?;
        tokio::time::timeout(Duration::from_secs(25), async {
            while draining.contains(peer) {
                tokio::time::sleep(Duration::from_millis(100)).await;
                draining.reap(state.revocations(), tokio::time::Instant::now());
            }
        })
        .await
        .map_err(|_| "the draining tunnel was still held")?;
        assert!(pair.connection.close_reason().is_some());

        pair.first.endpoint.close(0_u8.into(), b"test complete");
        pair.second.endpoint.close(0_u8.into(), b"test complete");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
