use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{Input, Output, bridge_io};

#[tokio::test]
async fn native_stdio_half_close_waits_for_response_and_peer_eof_cancels_input()
-> Result<(), Box<dyn std::error::Error>> {
    let (input_read, input_write) = std::os::unix::net::UnixStream::pair()?;
    let (output_write, output_read) = std::os::unix::net::UnixStream::pair()?;
    input_write.set_nonblocking(true)?;
    output_read.set_nonblocking(true)?;
    let input = Input::new(&input_read)?;
    let output = Output::new(&output_write)?;
    let mut producer = tokio::net::UnixStream::from_std(input_write)?;
    let mut consumer = tokio::net::UnixStream::from_std(output_read)?;
    let (local, mut peer) = tokio::net::UnixStream::pair()?;
    let worker = tokio::spawn(bridge_io(local, input, output, false));
    producer.write_all(b"request").await?;
    producer.shutdown().await?;
    let mut request = Vec::new();
    (&mut peer).take(32).read_to_end(&mut request).await?;
    assert_eq!(request, b"request");
    peer.write_all(b"response").await?;
    peer.shutdown().await?;
    let mut response = [0; 8];
    tokio::time::timeout(Duration::from_secs(2), consumer.read_exact(&mut response)).await??;
    assert_eq!(&response, b"response");
    tokio::time::timeout(Duration::from_secs(2), worker).await???;
    let (local, peer) = tokio::net::UnixStream::pair()?;
    let (held_input, _held_writer) = std::os::unix::net::UnixStream::pair()?;
    let worker = tokio::spawn(bridge_io(
        local,
        Input::new(&held_input)?,
        Output::new(&output_write)?,
        false,
    ));
    drop(peer);
    tokio::time::timeout(Duration::from_secs(2), worker).await???;
    Ok(())
}

/// A whole reply that ends when stdin has ended, but its last bytes may still
/// be stuck behind a full tunnel (they are on macOS, whose socket buffers are
/// smaller). Stdin has ended, so the exit must not say the exchange succeeded,
/// whichever side the bridge happens to look at first.
#[tokio::test]
async fn a_finished_stdin_that_was_not_all_sent_is_never_a_success() -> Result<(), Box<dyn std::error::Error>> {
    for run in 0..40 {
        let (input_read, input_write) = std::os::unix::net::UnixStream::pair()?;
        let (output_write, _output_read) = std::os::unix::net::UnixStream::pair()?;
        input_write.set_nonblocking(true)?;
        let (local, mut service) = tokio::net::UnixStream::pair()?;
        let worker = tokio::spawn(bridge_io(
            local,
            Input::new(&input_read)?,
            Output::new(&output_write)?,
            true,
        ));
        let mut producer = tokio::net::UnixStream::from_std(input_write)?;
        let producing = tokio::spawn(async move { producer.write_all(&vec![7; 22_000]).await });
        producing.await??;
        tokio::time::sleep(Duration::from_millis(10)).await;
        service.write_all(&[0, 0, 0, 2, b'o', b'k', 0, 0, 0, 0]).await?;
        drop(service);
        let outcome = tokio::time::timeout(Duration::from_secs(5), worker).await??;
        assert!(
            outcome
                .as_ref()
                .is_err_and(crate::control::tunnel_stream::is_unconfirmed),
            "run {run}: {outcome:?}"
        );
    }
    Ok(())
}

/// The documented exception: stdin open with nothing in it.
#[tokio::test]
async fn an_idle_stdin_lets_a_whole_reply_end_the_bridge() -> Result<(), Box<dyn std::error::Error>> {
    let (input_read, _input_write) = std::os::unix::net::UnixStream::pair()?;
    let (output_write, _output_read) = std::os::unix::net::UnixStream::pair()?;
    let (local, mut service) = tokio::net::UnixStream::pair()?;
    let worker = tokio::spawn(bridge_io(
        local,
        Input::new(&input_read)?,
        Output::new(&output_write)?,
        true,
    ));
    service.write_all(&[0, 0, 0, 2, b'o', b'k', 0, 0, 0, 0]).await?;
    tokio::time::timeout(Duration::from_secs(2), worker).await???;
    Ok(())
}

/// The service ends its reply at once and goes on reading. A stdin that is
/// still producing must be carried to its end, not cut with a success.
#[tokio::test]
async fn a_stdin_still_producing_after_the_reply_is_carried_to_its_end() -> Result<(), Box<dyn std::error::Error>> {
    const CHUNKS: usize = 300;
    let (input_read, input_write) = std::os::unix::net::UnixStream::pair()?;
    let (output_write, _output_read) = std::os::unix::net::UnixStream::pair()?;
    input_write.set_nonblocking(true)?;
    let (local, mut service) = tokio::net::UnixStream::pair()?;
    let worker = tokio::spawn(bridge_io(
        local,
        Input::new(&input_read)?,
        Output::new(&output_write)?,
        true,
    ));
    let mut producer = tokio::net::UnixStream::from_std(input_write)?;
    let producing = tokio::spawn(async move {
        for _ in 0..CHUNKS {
            producer.write_all(&[7; 1024]).await?;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        producer.shutdown().await
    });
    service.write_all(&[0, 0, 0, 2, b'o', b'k', 0, 0, 0, 0]).await?;
    let mut upload = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), service.read_to_end(&mut upload)).await??;
    assert_eq!(upload.len(), CHUNKS * 1024, "a stdin still producing was cut");
    service.write_all(&[0; 4]).await?;
    tokio::time::timeout(Duration::from_secs(5), worker).await???;
    producing.await??;
    Ok(())
}

/// A tunnel that stays open but takes nothing more cannot hold the bridge.
#[tokio::test]
async fn a_tunnel_that_takes_nothing_after_the_reply_ends_the_bridge_unconfirmed()
-> Result<(), Box<dyn std::error::Error>> {
    let (input_read, input_write) = std::os::unix::net::UnixStream::pair()?;
    let (output_write, _output_read) = std::os::unix::net::UnixStream::pair()?;
    input_write.set_nonblocking(true)?;
    let (local, mut service) = tokio::net::UnixStream::pair()?;
    let worker = tokio::spawn(bridge_io(
        local,
        Input::new(&input_read)?,
        Output::new(&output_write)?,
        true,
    ));
    let mut producer = tokio::net::UnixStream::from_std(input_write)?;
    let producing = tokio::spawn(async move { while producer.write_all(&[7; 4096]).await.is_ok() {} });
    service.write_all(&[0, 0, 0, 2, b'o', b'k', 0, 0, 0, 0]).await?;
    let outcome = tokio::time::timeout(Duration::from_secs(10), worker)
        .await
        .map_err(|_| "a tunnel that took nothing held the bridge")??;
    assert!(
        outcome
            .as_ref()
            .is_err_and(crate::control::tunnel_stream::is_unconfirmed),
        "{outcome:?}"
    );
    producing.abort();
    Ok(())
}
