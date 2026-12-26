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
