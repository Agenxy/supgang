use std::{net::SocketAddr, sync::Arc, time::Duration};

use super::{RelayGrantRuntime, announce, serve, sync_loop};
use crate::{
    identity::RootIdentity,
    ids::NodeId,
    peer_stream::{self, StreamKind},
    relay_grant::{GrantChange, RelayGrant, SignedRelayGrants, issue, store},
    service::{PeerEvent, rendezvous},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn now() -> Result<u64, Box<dyn std::error::Error>> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)?
        .as_secs())
}

fn granted(root: &RootIdentity, node: u8) -> Result<SignedRelayGrants, Box<dyn std::error::Error>> {
    let now = now()?;
    issue(
        None,
        root,
        GrantChange::Grant(RelayGrant {
            node_id: NodeId::from_bytes([node; 32]),
            not_after: now + 86_400,
            max_flows: 4,
            max_bytes_per_second: 1_000_000,
        }),
        now,
    )?
    .signed
    .ok_or_else(|| "grant issued no list".into())
}

async fn connected_pair() -> Result<(quinn::Endpoint, quinn::Endpoint, quinn::Connection, quinn::Connection), String> {
    let error = |error: &dyn std::fmt::Display| error.to_string();
    let server_identity = crate::transport::TransportIdentity::generate().map_err(|e| error(&e))?;
    let server = quinn::Endpoint::server(
        server_identity.server_config().map_err(|e| error(&e))?,
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .map_err(|e| error(&e))?;
    let client_identity = crate::transport::TransportIdentity::generate().map_err(|e| error(&e))?;
    let client = quinn::Endpoint::server(
        client_identity.server_config().map_err(|e| error(&e))?,
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )
    .map_err(|e| error(&e))?;
    let accepting = server.clone();
    let accepted = tokio::spawn(async move {
        accepting
            .accept()
            .await
            .ok_or("server endpoint closed")?
            .await
            .map_err(|error| error.to_string())
    });
    let client_connection = client
        .connect_with(
            crate::transport::pinned_client_config(server_identity.key_id()).map_err(|e| error(&e))?,
            server.local_addr().map_err(|e| error(&e))?,
            "supgang.invalid",
        )
        .map_err(|e| error(&e))?
        .await
        .map_err(|e| error(&e))?;
    let server_connection = accepted.await.map_err(|e| error(&e))??;
    Ok((server, client, server_connection, client_connection))
}

#[test]
fn an_announced_newer_list_is_pulled_and_offered_to_the_state_owner() -> TestResult {
    crate::transport::build_runtime()?.block_on(async {
        let root = RootIdentity::generate()?;
        let signed = granted(&root, 3)?;
        let (server, client, holder, puller) = connected_pair().await?;

        // The holder announces until the puller opens a pull, then answers
        // it, as its sync loop and peer actor do.
        let held = Some(Arc::new(signed.clone()));
        let serving = tokio::spawn(async move {
            let connection = holder.clone();
            let accept = peer_stream::accept(&connection);
            tokio::pin!(accept);
            loop {
                announce(&holder, held.as_deref());
                tokio::select! {
                    accepted = &mut accept => {
                        let (kind, send, receive) = accepted.map_err(|error| error.to_string())?;
                        if kind != StreamKind::RelayGrants {
                            return Err("unexpected stream kind".to_owned());
                        }
                        serve(send, receive, held.clone()).await;
                        return Ok::<_, String>(holder);
                    }
                    () = tokio::time::sleep(Duration::from_millis(100)) => {}
                }
            }
        });

        let peer = NodeId::from_bytes([7; 32]);
        let (events, mut received) = tokio::sync::mpsc::channel(4);
        let (announcements, announced) = tokio::sync::mpsc::channel(1);
        let (_held_sender, held_receiver) = tokio::sync::watch::channel(None);
        let capable = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let listener = tokio::spawn(rendezvous::listener(
            puller.clone(),
            peer,
            events.clone(),
            announcements,
        ));
        let syncing = tokio::spawn(sync_loop(
            puller.clone(),
            peer,
            held_receiver,
            announced,
            (events, std::sync::Arc::clone(&capable)),
        ));
        let PeerEvent::RelayGrants {
            peer: from,
            connection_id,
            grants,
        } = tokio::time::timeout(Duration::from_secs(5), received.recv())
            .await?
            .ok_or("event channel closed")?
        else {
            return Err("the pull did not offer a relay-grant list".into());
        };
        assert_eq!(from, peer);
        assert_eq!(connection_id, puller.stable_id());
        assert_eq!(*grants, signed);
        assert!(puller.close_reason().is_none(), "sync closed the session");
        // An announcing peer is a runtime that accepts relay streams.
        assert!(capable.load(std::sync::atomic::Ordering::Acquire));
        drop(serving.await??);
        listener.abort();
        syncing.abort();
        server.close(0_u8.into(), b"test complete");
        client.close(0_u8.into(), b"test complete");
        Ok(())
    })
}

#[test]
fn the_runtime_keeps_only_verified_newer_lists() -> TestResult {
    let directory = crate::storage::test_tempdir()?;
    let root = RootIdentity::generate()?;
    let key = root.verifying_key();
    let runtime = RelayGrantRuntime::load(directory.path(), &key);
    assert!(runtime.held().is_none());
    let peer = NodeId::from_bytes([9; 32]);

    let impostor = RootIdentity::generate()?;
    assert!(!runtime.merge(directory.path(), &key, peer, granted(&impostor, 1)?));
    assert!(runtime.held().is_none());
    assert_eq!(store::load(directory.path(), &key)?, None);

    let first = granted(&root, 1)?;
    let watcher = runtime.subscribe();
    assert!(runtime.merge(directory.path(), &key, peer, first.clone()));
    assert!(watcher.has_changed()?);
    assert_eq!(runtime.held().as_deref(), Some(&first));
    assert!(!runtime.merge(directory.path(), &key, peer, first.clone()));

    let second = issue(
        Some(&first),
        &root,
        GrantChange::Revoke(NodeId::from_bytes([1; 32])),
        now()?,
    )?
    .signed
    .ok_or("revocation issued no list")?;
    assert!(runtime.merge(directory.path(), &key, peer, second.clone()));
    assert!(!runtime.merge(directory.path(), &key, peer, first));
    assert_eq!(store::load(directory.path(), &key)?, Some(second.clone()));
    assert_eq!(
        RelayGrantRuntime::load(directory.path(), &key).held().as_deref(),
        Some(&second)
    );
    Ok(())
}
