use std::{
    io::{ErrorKind, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

use super::{MAX_FRAME_BYTES, Tunnel, deliver};

fn frame(bytes: &[u8]) -> Vec<u8> {
    let mut framed = u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes().to_vec();
    framed.extend_from_slice(bytes);
    framed
}

/// A framed tunnel over a socket that `send` was written to and then closed.
fn tunnel_reading(send: &[u8]) -> std::io::Result<Tunnel> {
    let (ours, theirs) = UnixStream::pair()?;
    let mut theirs = theirs;
    theirs.write_all(send)?;
    drop(theirs);
    Ok(Tunnel::framed(ours))
}

#[test]
fn a_final_empty_frame_is_a_clean_end() -> std::io::Result<()> {
    let mut sent = frame(b"hello, ");
    sent.extend(frame(b"world"));
    sent.extend(frame(b""));
    let mut received = Vec::new();
    tunnel_reading(&sent)?.read_to_end(&mut received)?;
    assert_eq!(received, b"hello, world");
    Ok(())
}

#[test]
fn an_end_without_the_final_frame_is_an_error_wherever_it_falls() -> std::io::Result<()> {
    let mut whole = frame(b"hello, ");
    whole.extend(frame(b"world"));
    // Between frames, inside a length prefix, and inside a frame's bytes.
    for cut in [0, whole.len(), 2, 9, whole.len() - 2] {
        let mut received = Vec::new();
        let read = tunnel_reading(whole.get(..cut).unwrap_or_default())?.read_to_end(&mut received);
        assert_eq!(
            read.map_err(|error| error.kind()),
            Err(ErrorKind::ConnectionAborted),
            "cut at {cut} read as {received:?}"
        );
    }
    Ok(())
}

#[test]
fn a_frame_longer_than_the_bound_is_refused() -> std::io::Result<()> {
    let too_long = u32::try_from(MAX_FRAME_BYTES + 1).unwrap_or(u32::MAX).to_be_bytes();
    let read = tunnel_reading(&too_long)?.read(&mut [0; 8]);
    assert_eq!(read.map_err(|error| error.kind()), Err(ErrorKind::InvalidData));
    Ok(())
}

#[test]
fn a_read_timeout_inside_a_length_prefix_loses_nothing() -> std::io::Result<()> {
    let (ours, mut theirs) = UnixStream::pair()?;
    let mut tunnel = Tunnel::framed(ours);
    tunnel.set_read_timeout(Some(Duration::from_millis(50)))?;
    let sent = frame(b"after a pause");
    theirs.write_all(sent.get(..2).unwrap_or_default())?;
    let waited = tunnel.read(&mut [0; 32]);
    assert!(
        waited.is_err_and(|error| matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)),
        "a read with half a length prefix did not wait"
    );
    theirs.write_all(sent.get(2..).unwrap_or_default())?;
    theirs.write_all(&frame(b""))?;
    drop(theirs);
    let mut received = Vec::new();
    tunnel.read_to_end(&mut received)?;
    assert_eq!(received, b"after a pause");
    Ok(())
}

#[test]
fn an_unframed_tunnel_reads_an_abnormal_end_as_an_ordinary_one() -> std::io::Result<()> {
    let (ours, mut theirs) = UnixStream::pair()?;
    theirs.write_all(b"raw")?;
    drop(theirs);
    let mut tunnel = Tunnel::unframed(ours);
    let mut received = Vec::new();
    tunnel.read_to_end(&mut received)?;
    assert_eq!(received, b"raw");
    Ok(())
}

#[test]
fn delivery_ends_its_writer_only_after_a_clean_end() -> Result<(), Box<dyn std::error::Error>> {
    crate::transport::build_runtime()?.block_on(async {
        let mut whole = frame(b"partial ");
        whole.extend(frame(b"answer"));
        for (sent, clean) in [([whole.clone(), frame(b"")].concat(), true), (whole, false)] {
            let (ours, theirs) = tokio::net::UnixStream::pair()?;
            let (mut output, mut reader) = tokio::net::UnixStream::pair()?;
            let mut theirs = theirs;
            tokio::io::AsyncWriteExt::write_all(&mut theirs, &sent).await?;
            drop(theirs);
            let delivered = deliver(ours, &mut output, true).await;
            assert_eq!(delivered.is_ok(), clean);
            if !clean {
                assert_eq!(
                    delivered.map_err(|error| error.kind()).err(),
                    Some(ErrorKind::ConnectionAborted)
                );
            }
            drop(output);
            let mut received = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut reader, &mut received).await?;
            assert_eq!(received, b"partial answer");
        }
        Ok(())
    })
}
