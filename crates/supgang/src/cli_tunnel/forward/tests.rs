//! `forward`'s listen address, and how a forwarded client learns what became
//! of its reply and its upload. The service is a plain socket here, so each
//! test chooses the exact order in which the tunnel's sides end.

use std::{io::ErrorKind, time::Duration};

use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream, UnixStream},
    task::JoinHandle,
};

use super::{Client, LINGER, loopback_listen, relay};
use crate::control::tunnel_stream::{MAX_FRAME_BYTES, is_unconfirmed};

type Error = Box<dyn std::error::Error>;
const BOUND: Duration = Duration::from_secs(20);

#[test]
fn only_loopback_sockets_and_bare_ports_are_accepted() {
    assert_eq!(
        loopback_listen("14331").map(|a| a.to_string()),
        Ok("127.0.0.1:14331".to_owned())
    );
    assert_eq!(
        loopback_listen("127.0.0.1:8080").map(|a| a.to_string()),
        Ok("127.0.0.1:8080".to_owned())
    );
    assert_eq!(
        loopback_listen("[::1]:8080").map(|a| a.to_string()),
        Ok("[::1]:8080".to_owned())
    );
    for refused in [
        "0.0.0.0:8080",
        "192.168.1.5:80",
        "[::]:80",
        "localhost:80",
        "0",
        "127.0.0.1:0",
        "",
    ] {
        assert!(loopback_listen(refused).is_err(), "{refused}");
    }
}

/// A client, the service's end of its tunnel, and the relay between them.
async fn relayed() -> Result<(TcpStream, UnixStream, JoinHandle<std::io::Result<()>>), Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let client = TcpStream::connect(listener.local_addr()?).await?;
    let (stream, _) = listener.accept().await?;
    let (mut tunnel, service) = UnixStream::pair()?;
    let relaying = tokio::spawn(async move {
        let mut client = Client { stream, ended: false };
        relay(&mut client, &mut tunnel, true).await
    });
    Ok((client, service, relaying))
}

/// A whole reply of `size` bytes with its end marker.
fn whole_reply(size: usize) -> Result<Vec<u8>, Error> {
    let mut framed = Vec::new();
    for part in vec![3; size].chunks(MAX_FRAME_BYTES) {
        framed.extend(u32::try_from(part.len())?.to_be_bytes());
        framed.extend(part);
    }
    framed.extend([0; 4]);
    Ok(framed)
}

#[tokio::test]
async fn a_client_that_finished_a_large_upload_the_service_refused_is_reset() -> Result<(), Error> {
    let (mut client, mut service, relaying) = relayed().await?;
    let upload = tokio::spawn(async move {
        client.write_all(&vec![9; 300_000]).await?;
        client.shutdown().await?;
        let mut reply = Vec::new();
        let read = client.read_to_end(&mut reply).await;
        Ok::<_, std::io::Error>((reply.len(), read.map_err(|error| error.kind()).err()))
    });
    // The upload is now stuck in full buffers; the service never reads it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    service.write_all(&whole_reply(5)?).await?;
    drop(service);
    assert_eq!(
        tokio::time::timeout(BOUND, upload).await???,
        (5, Some(ErrorKind::ConnectionReset)),
        "the reply was not whole, or an upload that did not arrive read as a clean end"
    );
    let outcome = tokio::time::timeout(BOUND, relaying).await??;
    assert!(outcome.as_ref().is_err_and(is_unconfirmed), "{outcome:?}");
    Ok(())
}

#[tokio::test]
async fn a_slow_client_still_uploading_gets_a_whole_early_reply() -> Result<(), Error> {
    const REPLY: usize = 1_000_000;
    let (client, mut service, relaying) = relayed().await?;
    let (mut from_forward, mut to_forward) = client.into_split();
    let uploading = tokio::spawn(async move { while to_forward.write_all(&[9; 4096]).await.is_ok() {} });
    let serving = tokio::spawn(async move {
        service
            .write_all(&whole_reply(REPLY).map_err(|error| std::io::Error::other(error.to_string()))?)
            .await
    });
    let (mut received, mut part) = (0, vec![0; 8192]);
    let ended = loop {
        match tokio::time::timeout(BOUND, from_forward.read(&mut part)).await? {
            Ok(0) => break Ok(()),
            Ok(count) => received += count,
            Err(error) => break Err(error.kind()),
        }
        tokio::time::sleep(Duration::from_millis(4)).await;
    };
    assert_eq!(
        (received, ended),
        (REPLY, Ok(())),
        "a whole reply was not delivered whole"
    );
    serving.await??;
    let outcome = tokio::time::timeout(BOUND, relaying).await??;
    assert!(outcome.is_err(), "the refused upload counted as sent");
    uploading.await?;
    Ok(())
}

#[tokio::test]
async fn an_idle_client_cannot_hold_its_connection_after_the_tunnel_is_gone() -> Result<(), Error> {
    let (mut client, mut service, relaying) = relayed().await?;
    client.write_all(b"request").await?;
    service.write_all(&whole_reply(5)?).await?;
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await?;
    assert_eq!(reply.len(), 5);
    drop(service);
    let outcome = tokio::time::timeout(LINGER + Duration::from_secs(5), relaying)
        .await
        .map_err(|_| "an idle client held its connection after the tunnel closed")??;
    assert!(outcome.is_err());
    Ok(())
}

#[tokio::test]
async fn a_client_whose_tunnel_cannot_be_opened_is_reset() -> Result<(), Error> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let nowhere = std::env::temp_dir().join(format!("supgang-no-service-{}", std::process::id()));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = tokio::spawn(super::serve(
        listener,
        nowhere,
        crate::ids::NodeId::from_bytes([7; 32]),
        *b"ssh\0\0\0\0\0\0\0\0\0\0\0\0\0",
        async {
            let _stopped = stopped.await;
        },
        |_| {},
    ));
    let mut client = TcpStream::connect(address).await?;
    let read = tokio::time::timeout(BOUND, client.read_to_end(&mut Vec::new())).await?;
    assert_eq!(
        read.map_err(|error| error.kind()),
        Err(ErrorKind::ConnectionReset),
        "a tunnel that never opened read as an empty reply"
    );
    let _sent = stop.send(());
    serving.await?;
    Ok(())
}

#[tokio::test]
async fn a_client_slower_than_the_limit_still_gets_a_whole_reply_and_its_end() -> Result<(), Error> {
    const REPLY: usize = 400_000;
    let (mut client, mut service, relaying) = relayed().await?;
    client.write_all(b"request").await?;
    let reply = whole_reply(REPLY)?;
    let serving = tokio::spawn(async move { service.write_all(&reply).await });
    let (mut received, mut part) = (0, vec![0; REPLY / 2]);
    while received < REPLY / 2 {
        received += client.read(&mut part).await?;
    }
    // The rest waits in the system's buffers, or in `forward`, past the limit.
    tokio::time::sleep(LINGER + Duration::from_secs(1)).await;
    let mut rest = Vec::new();
    tokio::time::timeout(BOUND, client.read_to_end(&mut rest)).await??;
    assert_eq!(received + rest.len(), REPLY);
    serving.await??;
    let _outcome = tokio::time::timeout(BOUND, relaying).await??;
    Ok(())
}
