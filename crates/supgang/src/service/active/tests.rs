use std::{collections::BTreeMap, net::SocketAddr, time::Duration};

use super::{ActiveConnection, SessionAuthorization, deauthorize_revoked, source_is_authorized};
use crate::{
    identity::DeviceIdentity, membership::MembershipRoles, record::Capabilities, state, transport::TransportIdentity,
};

#[test]
fn session_authority_requires_both_time_and_live_cancellation_state() -> Result<(), Box<dyn std::error::Error>> {
    let authorization = SessionAuthorization::new(100, 99).ok_or("fresh authorization missing")?;
    assert!(authorization.is_current(100));
    assert!(!authorization.is_current(101));
    authorization.invalidate();
    assert!(!authorization.is_current(99));
    assert!(SessionAuthorization::new(99, 100).is_none());
    Ok(())
}

#[test]
fn renewal_extends_shared_authority_without_shortening_or_reviving_it() -> Result<(), Box<dyn std::error::Error>> {
    let authorization = SessionAuthorization::new(100, 99).ok_or("fresh authorization missing")?;
    let retained = authorization.clone();
    authorization.renew(200, 100);
    assert!(retained.is_current(200));
    authorization.renew(150, 101);
    assert!(retained.is_current(200));
    authorization.renew(300, 201);
    assert!(!retained.is_current(201));
    let authorization = SessionAuthorization::new(100, 99).ok_or("fresh authorization missing")?;
    authorization.invalidate();
    authorization.renew(300, 99);
    assert!(!authorization.is_current(99));
    Ok(())
}

#[tokio::test]
async fn renewal_keeps_waiter_alive_past_original_expiry_then_revocation_wakes_it()
-> Result<(), Box<dyn std::error::Error>> {
    let authorization = SessionAuthorization::new(100, 100).ok_or("fresh authorization missing")?;
    let retained = authorization.clone();
    let waiter = tokio::spawn(async move { retained.wait_until_invalid(100).await });
    tokio::task::yield_now().await;
    authorization.renew(200, 100);
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert!(!waiter.is_finished());
    authorization.invalidate();
    tokio::time::timeout(Duration::from_secs(1), waiter).await??;
    Ok(())
}

#[test]
fn revocation_removes_authority_before_the_connection_can_emit_more_work() -> Result<(), Box<dyn std::error::Error>> {
    crate::transport::build_runtime()?.block_on(async {
        let temporary = crate::storage::test_tempdir()?;
        let mut local_state = state::initialize(temporary.path().join("state"))?;
        let peer = DeviceIdentity::generate()?;
        let issued_at = local_state.revocations().list.issued_at;
        local_state.issue_membership(
            &peer.verifying_key(),
            MembershipRoles::DEVICE,
            [7; 32],
            issued_at,
            issued_at.saturating_add(60),
        )?;

        let server_identity = TransportIdentity::generate()?;
        let server = quinn::Endpoint::server(server_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let client_identity = TransportIdentity::generate()?;
        let client = quinn::Endpoint::server(client_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let accepting = server.clone();
        let accepted = tokio::spawn(async move {
            accepting
                .accept()
                .await
                .ok_or("server closed")?
                .await
                .map_err(|error| error.to_string())
        });
        let client_connection = client
            .connect_with(
                crate::transport::pinned_client_config(server_identity.key_id())?,
                server.local_addr()?,
                "supgang.invalid",
            )?
            .await?;
        let connection = accepted.await??;
        let connection_id = connection.stable_id();
        let authorization =
            SessionAuthorization::new(issued_at.saturating_add(60), issued_at).ok_or("fresh authorization missing")?;
        let retained_authorization = authorization.clone();
        let mut admitted = ActiveConnection::new(connection, authorization, Capabilities::NONE);
        let mut record = crate::record::EndpointRecord {
            protocol_version: crate::record::ENDPOINT_RECORD_VERSION,
            hive_id: local_state.identity().hive_id,
            node_id: peer.node_id(),
            display_name: Some(crate::profile::PeerName::new("peer")?),
            transport_key_id: client_identity.key_id(),
            generation: 1,
            sequence: 1,
            issued_at,
            expires_at: issued_at.saturating_add(60),
            candidates: Vec::new(),
            capabilities: Capabilities::NONE,
            services: Vec::new(),
        };
        admitted.bind_authority_record(&record);
        record.expires_at = issued_at.saturating_add(120);
        record.generation = 2;
        admitted.renew_verified_record(peer.node_id(), &record, issued_at);
        assert!(!retained_authorization.is_current(record.expires_at));
        record.generation = 1;
        record.transport_key_id = server_identity.key_id();
        admitted.renew_verified_record(peer.node_id(), &record, issued_at);
        assert!(!retained_authorization.is_current(record.expires_at));
        record.transport_key_id = client_identity.key_id();
        admitted.renew_verified_record(local_state.identity().device.node_id(), &record, issued_at);
        assert!(!retained_authorization.is_current(record.expires_at));
        admitted.renew_verified_record(peer.node_id(), &record, issued_at);
        assert!(retained_authorization.is_current(record.expires_at));
        let mut active = BTreeMap::from([(peer.node_id(), admitted)]);
        assert!(source_is_authorized(
            &mut active,
            &local_state,
            peer.node_id(),
            connection_id,
            issued_at,
        ));

        let revocations = local_state.revoke(peer.node_id(), issued_at.saturating_add(1))?;
        deauthorize_revoked(&mut active, &revocations);
        assert!(active.is_empty());
        assert!(!retained_authorization.is_current(issued_at));
        tokio::time::timeout(Duration::from_secs(2), client_connection.closed()).await?;
        server.close(0_u8.into(), b"test complete");
        client.close(0_u8.into(), b"test complete");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

#[test]
fn on_link_connection_admitted_after_network_move_still_records_departed_link() -> Result<(), Box<dyn std::error::Error>>
{
    let home_v4 = crate::network::InterfaceNetwork::new("192.168.1.2".parse()?, "255.255.255.0".parse()?);
    let home_v6 = crate::network::InterfaceNetwork::new("2600:1:2:3::12".parse()?, "ffff:ffff:ffff:ffff::".parse()?);
    let cell_v4 = crate::network::InterfaceNetwork::new("10.30.0.1".parse()?, "255.255.255.0".parse()?);
    let cell_v6 = crate::network::InterfaceNetwork::new("2607:4:5:6::11".parse()?, "ffff:ffff:ffff:ffff::".parse()?);
    let home = [home_v4, home_v6];
    let cellular = [cell_v4, cell_v6];

    // Home-LAN IPv4 connection finishing admission after the OS already
    // switched to cellular (before interface refresh updated known_networks).
    assert_eq!(
        super::connection_link("192.168.1.1".parse()?, Some("192.168.1.2".parse()?), &cellular, &home),
        Some(home_v4)
    );
    // Home-LAN IPv6 connection finishing admission after moving to cellular.
    assert_eq!(
        super::connection_link(
            "2600:1:2:3::11".parse()?,
            Some("2600:1:2:3::12".parse()?),
            &cellular,
            &home,
        ),
        Some(home_v6)
    );
    // New cellular IPv6 connection to Solis's global IPv6 address must not
    // be misclassified as on-link against the pre-refresh home snapshot.
    assert_eq!(
        super::connection_link(
            "2600:1:2:3::11".parse()?,
            Some("2607:4:5:6::11".parse()?),
            &cellular,
            &home,
        ),
        None
    );
    // Routed connection through a gateway stays unlinked (left to QUIC).
    assert_eq!(
        super::connection_link("9.9.9.9".parse()?, Some("192.168.1.2".parse()?), &home, &home),
        None
    );
    Ok(())
}

#[test]
fn departed_home_lan_connection_admitted_after_move_is_retired_on_refresh() -> Result<(), Box<dyn std::error::Error>> {
    use crate::simnet::{Firewall6, Nat44, Network, SiteSpec, V4Access, V6Access};
    let network = Network::new(22);
    let home = network.add_site(SiteSpec {
        v4: Some(V4Access::Translated {
            public: "9.9.9.9".parse()?,
            lan: "192.168.1.0".parse()?,
            nat: Nat44::home_router(),
        }),
        v6: Some(V6Access {
            prefix: "2600:1:2:3::".parse()?,
            firewall: Firewall6::default_deny(),
        }),
    })?;
    let away = network.add_site(SiteSpec {
        v4: Some(V4Access::Translated {
            public: "8.8.4.4".parse()?,
            lan: "10.30.0.0".parse()?,
            nat: Nat44::symmetric(),
        }),
        v6: Some(V6Access {
            prefix: "2607:4:5:6::".parse()?,
            firewall: Firewall6::default_deny(),
        }),
    })?;
    let solis = network.add_host(Some(home))?;
    let laptop = network.add_host(Some(home))?;
    let _view = crate::network::simulated::install(std::sync::Arc::new(crate::simnet::HostView::new(
        std::sync::Arc::clone(&network),
        laptop,
    )));
    let known_networks = crate::network::interface_networks()?;

    crate::transport::build_runtime()?.block_on(async {
        let solis_id = TransportIdentity::generate()?;
        let laptop_id = TransportIdentity::generate()?;
        let solis_endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(solis_id.server_config()?),
            network.bind(solis, 44_330)?,
            std::sync::Arc::new(quinn::TokioRuntime),
        )?;
        let laptop_endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(laptop_id.server_config()?),
            network.bind(laptop, 44_330)?,
            std::sync::Arc::new(quinn::TokioRuntime),
        )?;
        let accepting = solis_endpoint.clone();
        let accepted = tokio::spawn(async move {
            accepting
                .accept()
                .await
                .ok_or("solis closed")?
                .await
                .map_err(|error| error.to_string())
        });
        let laptop_connection = laptop_endpoint
            .connect_with(
                crate::transport::pinned_client_config(solis_id.key_id())?,
                SocketAddr::from(([192, 168, 1, 1], 44_330)),
                "supgang.invalid",
            )?
            .await?;
        let _solis_connection = accepted.await??;

        // Host moves to cellular before ActiveConnection is admitted.
        network.move_host(laptop, Some(away))?;
        let cellular = crate::network::interface_networks()?;
        let peer = DeviceIdentity::generate()?.node_id();
        let now = 1_700_000_000;
        let authorization = SessionAuthorization::new(now + 60, now).ok_or("fresh authorization missing")?;
        let admitted = ActiveConnection::new_with_known_networks(
            laptop_connection.clone(),
            authorization.clone(),
            Capabilities::NONE,
            &known_networks,
        );
        let mut active = BTreeMap::from([(peer, admitted)]);
        super::retire_unroutable(&mut active, &cellular);
        assert!(
            active.is_empty(),
            "home-LAN connection admitted across network move was not retired"
        );
        assert!(!authorization.is_current(now));
        assert!(laptop_connection.close_reason().is_some());
        solis_endpoint.close(0_u8.into(), b"test complete");
        laptop_endpoint.close(0_u8.into(), b"test complete");
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}
