//! The relay and target roles over real loopback QUIC sessions: every refusal
//! is an explicit code, an accepted flow is spliced, and a flow the relay ends
//! is reset with its reason, never closed silently.

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use quinn::{Connection, Endpoint, VarInt};

use super::{HeldGrants, RelayPath};
use crate::{
    ids::NodeId,
    peer_stream::{self, StreamKind},
    relay_flow::{
        splice::Leg,
        wire::{self, Preface, REPLY_BYTES, RelayStatus, Reply},
    },
    relay_grant::{GrantChange, RelayGrant, SignedRelayGrants, issue},
    service::active::{ActiveConnection, SessionAuthorization},
    state::{self, LocalState},
    storage::LocalIdentity,
    transport::TransportIdentity,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Held = tokio::sync::watch::Sender<HeldGrants>;

fn now() -> u64 {
    super::unix_now()
}

struct Member {
    _directory: tempfile::TempDir,
    state: std::path::PathBuf,
    path: RelayPath,
    held: Held,
    node: NodeId,
}

fn member(identity_from: Option<&LocalState>) -> Result<(Member, Option<LocalState>), Box<dyn std::error::Error>> {
    let directory = crate::storage::test_tempdir()?;
    let state_path = directory.path().join("state");
    let local = state::initialize(&state_path)?;
    let identity: &LocalIdentity = identity_from.map_or_else(|| local.identity(), LocalState::identity);
    let (held, receiver) = tokio::sync::watch::channel(None);
    let path = RelayPath::new(
        &TransportIdentity::generate()?,
        identity,
        Arc::new(state_path.clone()),
        receiver,
        super::super::blocks::Blocks::default(),
    )?;
    let node = local.identity().device.node_id();
    Ok((
        Member {
            _directory: directory,
            state: state_path,
            path,
            held,
            node,
        },
        Some(local),
    ))
}

fn grant(local: &LocalState, nodes: &[NodeId]) -> Result<Arc<SignedRelayGrants>, Box<dyn std::error::Error>> {
    let root = local.identity().root.as_ref().ok_or("test state holds no root")?;
    let mut held: Option<SignedRelayGrants> = None;
    for node in nodes {
        let issued = issue(
            held.as_ref(),
            root,
            GrantChange::Grant(RelayGrant {
                node_id: *node,
                not_after: now() + 3_600,
                max_flows: 4,
                max_bytes_per_second: 1_000_000,
            }),
            now(),
        )?;
        held = issued.signed;
    }
    Ok(Arc::new(held.ok_or("no grant issued")?))
}

async fn connected_pair() -> Result<(Endpoint, Endpoint, Connection, Connection), Box<dyn std::error::Error>> {
    let server_identity = TransportIdentity::generate()?;
    let server = Endpoint::server(server_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let client_identity = TransportIdentity::generate()?;
    let client = Endpoint::server(client_identity.server_config()?, SocketAddr::from(([127, 0, 0, 1], 0)))?;
    let accepting = server.clone();
    let accepted = tokio::spawn(async move { accepting.accept().await?.await.ok() });
    let client_connection = client
        .connect_with(
            crate::transport::pinned_client_config(server_identity.key_id())?,
            server.local_addr()?,
            "supgang.invalid",
        )?
        .await?;
    let server_connection = accepted.await?.ok_or("loopback accept failed")?;
    Ok((server, client, server_connection, client_connection))
}

fn authorization() -> Result<SessionAuthorization, Box<dyn std::error::Error>> {
    SessionAuthorization::new(now() + 600, now()).ok_or_else(|| "authorization missing".into())
}

/// Serves every kind-7 stream `peer` opens on `connection` with `path`.
fn serve_streams(path: RelayPath, connection: Connection, peer: NodeId) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(authorization) = authorization() else {
            return;
        };
        let mut tasks = tokio::task::JoinSet::new();
        while let Ok((StreamKind::Relay, send, receive)) = peer_stream::accept(&connection).await {
            let path = path.clone();
            let connection = connection.clone();
            let authorization = authorization.clone();
            tasks.spawn(async move {
                path.serve(peer, &connection, &authorization, Leg { send, receive })
                    .await;
            });
        }
    })
}

async fn open(connection: &Connection, preface: Preface) -> Result<(Leg, Reply), Box<dyn std::error::Error>> {
    let (mut send, mut receive) = peer_stream::open(connection, StreamKind::Relay).await?;
    send.write_all(&wire::encode_preface(&preface)).await?;
    let mut bytes = [0_u8; REPLY_BYTES];
    tokio::time::timeout(Duration::from_secs(5), receive.read_exact(&mut bytes)).await??;
    Ok((
        Leg { send, receive },
        wire::decode_reply(bytes).map_err(RelayStatus::code)?,
    ))
}

fn open_to(target: NodeId) -> Preface {
    Preface::Open {
        target,
        flow_id: [7; 16],
    }
}

#[test]
fn a_relay_refuses_every_unservable_open_with_an_explicit_code() -> TestResult {
    crate::transport::build_runtime()?.block_on(async {
        let (relay, relay_state) = member(None)?;
        let relay_state = relay_state.ok_or("missing state")?;
        let requester = NodeId::from_bytes([1; 32]);
        let absent = NodeId::from_bytes([2; 32]);
        let stranger = NodeId::from_bytes([3; 32]);
        relay.path.set_members(BTreeMap::from([
            (relay.node, now() + 3_600),
            (requester, now() + 3_600),
            (absent, now() + 3_600),
        ]));
        let (server, client, at_relay, at_requester) = connected_pair().await?;
        let serving = serve_streams(relay.path.clone(), at_relay, requester);

        let code = |reply: Reply| reply.status;
        assert_eq!(
            code(open(&at_requester, open_to(absent)).await?.1),
            RelayStatus::NotGranted
        );
        relay.held.send_replace(Some(grant(&relay_state, &[relay.node])?));
        assert_eq!(
            code(open(&at_requester, open_to(absent)).await?.1),
            RelayStatus::TargetNotConnected
        );
        assert_eq!(
            code(open(&at_requester, open_to(requester)).await?.1),
            RelayStatus::InvalidTarget
        );
        assert_eq!(
            code(open(&at_requester, open_to(relay.node)).await?.1),
            RelayStatus::InvalidTarget
        );
        assert_eq!(
            code(open(&at_requester, open_to(stranger)).await?.1),
            RelayStatus::NotMember
        );
        // The owner's local opt-out wins over a current grant.
        crate::settings::set_relay_serving(&relay.state, false)?;
        assert_eq!(
            code(open(&at_requester, open_to(absent)).await?.1),
            RelayStatus::DisabledLocally
        );
        let status = relay.path.runtime_status();
        assert_eq!(status.serving, "off");
        for name in [
            "relay_not_granted",
            "target_not_connected",
            "invalid_target",
            "not_member",
            "relay_disabled_locally",
        ] {
            assert!(
                status.refusals.get(name).is_some_and(|count| *count > 0),
                "{name}: {status:?}"
            );
        }
        crate::settings::set_relay_serving(&relay.state, true)?;
        assert_eq!(relay.path.runtime_status().serving, "on");
        serving.abort();
        server.close(0_u8.into(), b"done");
        client.close(0_u8.into(), b"done");
        Ok(())
    })
}

#[test]
fn an_accepted_flow_is_spliced_and_a_relay_ended_flow_is_reset_with_its_code() -> TestResult {
    crate::transport::build_runtime()?.block_on(async {
        let (relay, relay_state) = member(None)?;
        let relay_state = relay_state.ok_or("missing state")?;
        // The target shares the relay's hive root so the grant verifies there.
        let (target, _) = member(Some(&relay_state))?;
        let requester = NodeId::from_bytes([1; 32]);
        let target_node = NodeId::from_bytes([2; 32]);
        let held = grant(&relay_state, &[relay.node])?;
        relay.held.send_replace(Some(Arc::clone(&held)));
        target.held.send_replace(Some(held));
        let standing = BTreeMap::from([
            (relay.node, now() + 3_600),
            (requester, now() + 3_600),
            (target_node, now() + 3_600),
        ]);
        relay.path.set_members(standing.clone());
        target.path.set_members(standing);

        let (server_a, client_a, at_relay, at_requester) = connected_pair().await?;
        let (server_t, client_t, at_target, relay_to_target) = connected_pair().await?;
        let route = ActiveConnection::new(relay_to_target, authorization()?, crate::record::Capabilities::NONE);
        route
            .relay_capable_flag()
            .store(true, std::sync::atomic::Ordering::Release);
        relay.path.set_routes(BTreeMap::from([(target_node, route)]));
        let relaying = serve_streams(relay.path.clone(), at_relay, requester);
        let targeting = serve_streams(target.path.clone(), at_target, relay.node);

        let (mut leg, reply) = open(&at_requester, open_to(target_node)).await?;
        assert_eq!(reply.status, RelayStatus::Accepted);
        // The target attached the flow to its virtual socket for the inner session.
        let attached = async {
            while target.path.socket().flows() == 0 || relay.path.runtime_status().active_flows == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), attached).await?;
        assert_eq!(target.path.runtime_status().relayed_inbound_flows, 1);
        leg.send.write_all(&[0, 1, 0xab]).await?;

        // The relay sheds: the flow ends with a reset carrying the code.
        relay.path.shed_newest(tokio::time::Instant::now());
        let mut buffer = [0_u8; 8];
        let ended = tokio::time::timeout(Duration::from_secs(5), leg.receive.read(&mut buffer)).await?;
        assert!(
            matches!(ended, Err(quinn::ReadError::Reset(code)) if code == VarInt::from(RelayStatus::Shedding as u8)),
            "{ended:?}"
        );
        let freed = async {
            while relay.path.runtime_status().active_flows != 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), freed).await?;
        assert_eq!(relay.path.runtime_status().shed, 1);
        relaying.abort();
        targeting.abort();
        for endpoint in [server_a, client_a, server_t, client_t] {
            endpoint.close(0_u8.into(), b"done");
        }
        Ok(())
    })
}

#[test]
fn a_target_accepts_relayed_flows_only_from_a_granted_relay() -> TestResult {
    crate::transport::build_runtime()?.block_on(async {
        let (target, target_state) = member(None)?;
        let target_state = target_state.ok_or("missing state")?;
        let relay = NodeId::from_bytes([5; 32]);
        let source = NodeId::from_bytes([6; 32]);
        target.path.set_members(BTreeMap::from([
            (relay, now() + 3_600),
            (source, now() + 3_600),
            (target.node, now() + 3_600),
        ]));
        let (server, client, at_target, at_relay) = connected_pair().await?;
        let serving = serve_streams(target.path.clone(), at_target, relay);
        let incoming = |source| Preface::Incoming {
            source,
            flow_id: [9; 16],
        };
        assert_eq!(
            open(&at_relay, incoming(source)).await?.1.status,
            RelayStatus::NotGranted
        );
        target.held.send_replace(Some(grant(&target_state, &[relay])?));
        assert_eq!(
            open(&at_relay, incoming(relay)).await?.1.status,
            RelayStatus::InvalidTarget
        );
        assert_eq!(
            open(&at_relay, incoming(NodeId::from_bytes([8; 32]))).await?.1.status,
            RelayStatus::NotMember
        );
        let mut held = Vec::new();
        for _ in 0..crate::relay_flow::guard::MAX_INBOUND_RELAYED_FLOWS {
            let (leg, reply) = open(&at_relay, incoming(source)).await?;
            assert_eq!(reply.status, RelayStatus::Accepted);
            held.push(leg);
        }
        assert_eq!(target.path.socket().flows(), held.len());
        assert_eq!(
            open(&at_relay, incoming(source)).await?.1.status,
            RelayStatus::AtCapacity
        );
        serving.abort();
        server.close(0_u8.into(), b"done");
        client.close(0_u8.into(), b"done");
        Ok(())
    })
}

#[test]
fn a_relay_is_chosen_only_after_two_failed_rounds_and_only_with_a_grant() -> TestResult {
    crate::transport::build_runtime()?.block_on(async {
        let (requester, requester_state) = member(None)?;
        let requester_state = requester_state.ok_or("missing state")?;
        let granted = NodeId::from_bytes([5; 32]);
        let ungranted = NodeId::from_bytes([6; 32]);
        let target = NodeId::from_bytes([9; 32]);
        requester.path.set_members(BTreeMap::from([
            (granted, now() + 3_600),
            (ungranted, now() + 3_600),
            (target, now() + 3_600),
        ]));
        // Hold the far ends: dropping one closes the session it belongs to.
        let (server_g, client_g, _at_granted, to_granted) = connected_pair().await?;
        let (server_u, client_u, _at_ungranted, to_ungranted) = connected_pair().await?;
        let mut active = BTreeMap::new();
        for (node, connection) in [(granted, to_granted), (ungranted, to_ungranted)] {
            let entry = ActiveConnection::new(connection, authorization()?, crate::record::Capabilities::NONE);
            entry
                .relay_capable_flag()
                .store(true, std::sync::atomic::Ordering::Release);
            active.insert(node, entry);
        }

        // Connected and relay-capable is not enough: with no grant, never.
        for _ in 0..4 {
            assert!(requester.path.select_relay(target, &active, now()).is_none());
        }
        requester.held.send_replace(Some(grant(&requester_state, &[granted])?));
        let target_two = NodeId::from_bytes([10; 32]);
        let mut members = BTreeMap::from([
            (granted, now() + 3_600),
            (ungranted, now() + 3_600),
            (target, now() + 3_600),
        ]);
        members.insert(target_two, now() + 3_600);
        requester.path.set_members(members);
        assert!(requester.path.select_relay(target_two, &active, now()).is_none());
        assert!(requester.path.select_relay(target_two, &active, now()).is_none());
        let (chosen, _) = requester
            .path
            .select_relay(target_two, &active, now())
            .ok_or("no relay after two failed rounds")?;
        assert_eq!(chosen, granted);
        // One attempt per target at a time; finishing it starts the count over.
        assert!(requester.path.select_relay(target_two, &active, now()).is_none());
        requester.path.attempt_finished(target_two);
        assert!(requester.path.select_relay(target_two, &active, now()).is_none());
        // A connected target is never relayed to.
        assert!(requester.path.select_relay(granted, &active, now()).is_none());
        for endpoint in [server_g, client_g, server_u, client_u] {
            endpoint.close(0_u8.into(), b"done");
        }
        Ok(())
    })
}
