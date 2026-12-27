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

#[test]
fn a_second_empty_frame_confirms_the_upload_and_its_absence_does_not() -> std::io::Result<()> {
    let mut reply = frame(b"answer");
    reply.extend(frame(b""));
    for (sent, confirmed) in [([reply.clone(), frame(b"")].concat(), true), (reply.clone(), false)] {
        let mut tunnel = tunnel_reading(&sent)?;
        let mut received = Vec::new();
        tunnel.read_to_end(&mut received)?;
        assert_eq!(received, b"answer", "the reply is whole either way");
        let confirmation = tunnel.confirm_upload();
        if confirmed {
            confirmation?;
        } else {
            assert!(
                confirmation.as_ref().is_err_and(super::is_unconfirmed),
                "a missing confirmation read as {confirmation:?}"
            );
        }
    }
    let mut early = tunnel_reading(&reply)?;
    assert_eq!(
        early.confirm_upload().map_err(|error| error.kind()),
        Err(ErrorKind::InvalidData),
        "a confirmation was read before the reply ended"
    );
    let mut trailing = tunnel_reading(&[reply, frame(b"late")].concat())?;
    trailing.read_to_end(&mut Vec::new())?;
    assert_eq!(
        trailing.confirm_upload().map_err(|error| error.kind()),
        Err(ErrorKind::InvalidData)
    );
    Ok(())
}

#[test]
fn an_unconfirmed_upload_is_told_apart_from_a_cut_reply() -> Result<(), Box<dyn std::error::Error>> {
    crate::transport::build_runtime()?.block_on(async {
        let mut reply = frame(b"answer");
        reply.extend(frame(b""));
        for (sent, confirmed) in [([reply.clone(), frame(b"")].concat(), true), (reply.clone(), false)] {
            let (mut ours, mut theirs) = tokio::net::UnixStream::pair()?;
            tokio::io::AsyncWriteExt::write_all(&mut theirs, &sent).await?;
            drop(theirs);
            let (mut output, _reader) = tokio::net::UnixStream::pair()?;
            deliver(&mut ours, &mut output, true).await?;
            let confirmation = super::confirmed(&mut ours).await;
            assert_eq!(confirmation.is_ok(), confirmed);
            if !confirmed {
                assert!(confirmation.as_ref().is_err_and(super::is_unconfirmed));
            }
        }
        let cut = deliver(tunnel_cut()?, tokio::io::sink(), true).await;
        assert!(cut.as_ref().is_err_and(|error| !super::is_unconfirmed(error)));
        Ok(())
    })
}

fn tunnel_cut() -> std::io::Result<tokio::net::UnixStream> {
    let (ours, mut theirs) = UnixStream::pair()?;
    theirs.write_all(&frame(b"part"))?;
    drop(theirs);
    ours.set_nonblocking(true)?;
    tokio::net::UnixStream::from_std(ours)
}

/// A read half that ends the way Linux ends a socket whose other side closed
/// with bytes unread: what had arrived, then a reset.
struct ResetAfter(std::io::Cursor<Vec<u8>>);

impl tokio::io::AsyncRead for ResetAfter {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        let read = std::pin::Pin::new(&mut self.0).poll_read(context, buffer);
        if buffer.filled().len() == before {
            return std::task::Poll::Ready(Err(ErrorKind::ConnectionReset.into()));
        }
        read
    }
}

#[test]
fn a_service_that_closes_with_bytes_unread_reads_as_the_same_missing_marker() -> Result<(), Box<dyn std::error::Error>>
{
    crate::transport::build_runtime()?.block_on(async {
        let mut whole = ResetAfter(std::io::Cursor::new([frame(b"answer"), frame(b"")].concat()));
        deliver(&mut whole, tokio::io::sink(), true).await?;
        let confirmation = super::confirmed(&mut whole).await;
        assert!(
            confirmation.as_ref().is_err_and(super::is_unconfirmed),
            "{confirmation:?}"
        );

        for part in [frame(b"part"), frame(b"part").into_iter().take(6).collect()] {
            let cut = deliver(ResetAfter(std::io::Cursor::new(part)), tokio::io::sink(), true).await;
            assert!(
                cut.as_ref()
                    .is_err_and(|error| error.kind() == ErrorKind::ConnectionAborted && !super::is_unconfirmed(error)),
                "{cut:?}"
            );
        }
        Ok(())
    })
}

/// The same through the blocking reader, over a real socket closed with
/// bytes unread, whichever way this system reports that.
#[test]
fn a_blocking_reader_names_the_missing_marker_when_bytes_were_left_unread() -> std::io::Result<()> {
    for (sent, whole) in [([frame(b"answer"), frame(b"")].concat(), true), (frame(b"part"), false)] {
        let (ours, mut theirs) = UnixStream::pair()?;
        let mut tunnel = Tunnel::framed(ours);
        tunnel.write_all(b"never read")?;
        theirs.write_all(&sent)?;
        drop(theirs);
        let read = tunnel.read_to_end(&mut Vec::new());
        if whole {
            read?;
            let confirmation = tunnel.confirm_upload();
            assert!(
                confirmation.as_ref().is_err_and(super::is_unconfirmed),
                "{confirmation:?}"
            );
        } else {
            assert_eq!(read.map_err(|error| error.kind()), Err(ErrorKind::ConnectionAborted));
        }
    }
    Ok(())
}
