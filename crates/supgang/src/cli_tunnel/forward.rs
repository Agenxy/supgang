//! A loopback TCP listener on this computer whose connections each ride one
//! authenticated service stream to a named peer service, so a browser or any
//! TCP client reaches it as if it were local. Nothing listens beyond loopback.

use std::{
    future::Future,
    io::Write,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use tokio::{net::TcpListener, sync::Semaphore};

use crate::{
    cli::{render_error, render_json},
    cli_control,
    control::{
        self,
        tunnel_stream::{self, Reads, Sent, Watched},
    },
    ids::NodeId,
    record::ServiceName,
    transport, tunnel_policy,
};

/// Concurrent forwarded connections; more are closed at once rather than queued.
pub const MAX_FORWARDED_CONNECTIONS: usize = 32;

/// Parses a listen address that can only be a loopback socket. A bare port
/// listens on 127.0.0.1.
pub fn loopback_listen(text: &str) -> Result<SocketAddr, &'static str> {
    let address = text.parse::<u16>().map_or_else(
        |_| {
            text.parse::<SocketAddr>()
                .map_err(|_| "listen address must be a port or a loopback socket")
        },
        |port| Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
    )?;
    if !address.ip().is_loopback() {
        return Err("forward listens only on loopback (127.0.0.1 or [::1])");
    }
    if address.port() == 0 {
        return Err("listen port must be nonzero");
    }
    Ok(address)
}

/// Accepts connections until `shutdown` resolves, carrying each through one
/// service stream. A failed stream closes only that connection.
pub async fn serve(
    listener: TcpListener,
    directory: PathBuf,
    target: NodeId,
    name: [u8; 16],
    shutdown: impl std::future::Future<Output = ()>,
    report: impl Fn(&str) + Send + Sync + 'static,
) {
    let admission = Arc::new(Semaphore::new(MAX_FORWARDED_CONNECTIONS));
    let report = Arc::new(report);
    let mut connections = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => accepted,
            Some(_finished) = connections.join_next(), if !connections.is_empty() => continue,
        };
        let Ok((stream, _)) = accepted else { continue };
        let mut client = Client { stream, ended: false };
        let Ok(permit) = Arc::clone(&admission).try_acquire_owned() else {
            report("forward is at its connection limit; a connection was closed");
            continue;
        };
        let directory = directory.clone();
        let report = Arc::clone(&report);
        connections.spawn(async move {
            let _permit = permit;
            // Owned here from the start, so a client is reset, not ended, when
            // its tunnel cannot be opened or `forward` stops first.
            let client = &mut client;
            let opened = tokio::task::spawn_blocking(move || control::connect_tunnel(&directory, target, name)).await;
            let (stream, framed) = match opened {
                Ok(Ok(tunnel)) => tunnel.into_parts(),
                Ok(Err(failure)) => {
                    report(&failure.message);
                    return;
                }
                Err(_) => return,
            };
            let Ok(()) = stream.set_nonblocking(true) else { return };
            let Ok(mut tunnel) = tokio::net::UnixStream::from_std(stream) else {
                return;
            };
            let _ended = relay(client, &mut tunnel, framed).await;
        });
    }
    connections.shutdown().await;
}

/// A forwarded client. Unless its reply was ended, it reads a reset when it
/// is dropped, however that came about: a tunnel that could not be opened or was
/// cut, an error, or `forward` itself stopping. So a short answer is never taken for a whole one.
struct Client {
    stream: tokio::net::TcpStream,
    ended: bool,
}

impl Drop for Client {
    fn drop(&mut self) {
        if !self.ended {
            let _reset = self.stream.set_zero_linger();
        }
    }
}

/// How long a client that was sending when its reply ended may take to show
/// that it had already finished.
const FINISH_WAIT: Duration = Duration::from_secs(2);

/// How long a client may keep its connection once its tunnel is gone. Closing
/// at once, with the client's bytes unread, would make the system discard the
/// end of a whole reply that a slow client has yet to read.
const LINGER: Duration = if cfg!(test) {
    Duration::from_secs(4)
} else {
    Duration::from_secs(30)
};

/// Discards what the client still sends until it finishes or leaves. `false`
/// means it was still connected after `limit`.
async fn finishes<R: tokio::io::AsyncRead + Unpin>(client: &mut R, limit: Duration) -> bool {
    tokio::time::timeout(limit, tokio::io::copy(client, &mut tokio::io::sink()))
        .await
        .is_ok()
}

/// Waits for a client whose reply has ended, while its tunnel lasts. `true`
/// means it finished and everything it sent was acknowledged; `false`, that
/// the tunnel is gone. The service closes the tunnel when the upload fails,
/// which an idle client alone would never show.
async fn open_client<R: tokio::io::AsyncRead + Unpin>(
    sending: Pin<&mut impl Future<Output = std::io::Result<Sent>>>,
    from_peer: R,
) -> std::io::Result<bool> {
    let confirmed = tunnel_stream::confirmed(from_peer);
    tokio::pin!(confirmed);
    tokio::select! {
        sent = sending => {
            if sent? == Sent::TunnelClosed {
                return Ok(false);
            }
            confirmed.await?;
            Ok(true)
        }
        result = &mut confirmed => Ok(result.is_ok()),
    }
}

/// Carries one forwarded connection both ways until each side has ended.
///
/// A client that finished sending before its reply ended gets that end only
/// once the service confirms that everything it sent was acknowledged;
/// otherwise it is reset. A client that is still open when a whole reply
/// ends gets the end at once if it is idle, since one that waits for it before
/// it finishes would otherwise wait forever, and within [`FINISH_WAIT`] twice
/// over if it goes on sending. That end confirms only the reply. Once the
/// tunnel is gone such a client has [`LINGER`] to finish.
async fn relay(client: &mut Client, tunnel: &mut tokio::net::UnixStream, framed: bool) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let Client { stream, ended } = client;
    let (mut from_client, mut to_client) = stream.split();
    let (mut from_peer, to_peer) = tunnel.split();
    let reads = Reads::default();
    let mut sending = Box::pin(tunnel_stream::send(Watched::new(&mut from_client, &reads), to_peer));
    let sent = {
        let reply = tunnel_stream::deliver_unended(&mut from_peer, &mut to_client, framed);
        tokio::pin!(reply);
        tokio::select! {
            sent = &mut sending => {
                let sent = sent?;
                // The reply decides whether it was cut short, even when the
                // service closed the tunnel under the client first.
                reply.await?;
                Some(sent)
            }
            result = &mut reply => { result?; None }
        }
    };
    let sent = match sent {
        // What the client already sent, its end included, may only be waiting
        // for a full tunnel. A client that keeps sending gets its end anyway.
        None if framed => {
            let settled = tunnel_stream::unless_idle(sending.as_mut(), &reads);
            tokio::time::timeout(FINISH_WAIT, settled).await.unwrap_or(Ok(None))?
        }
        sent => sent,
    };
    match sent {
        Some(Sent::Finished) => {
            if framed {
                tunnel_stream::confirmed(&mut from_peer).await?;
            }
            to_client.shutdown().await?;
            *ended = true;
            return Ok(());
        }
        Some(Sent::TunnelClosed) => {
            drop(sending);
            // An unframed reply cannot say whether it was whole. A client that
            // had finished must learn that its bytes did not all arrive.
            if !framed || finishes(&mut from_client, FINISH_WAIT).await {
                return Err(tunnel_stream::closed_before_the_caller_finished());
            }
            to_client.shutdown().await?;
            *ended = true;
        }
        None => {
            to_client.shutdown().await?;
            *ended = true;
            if !framed {
                sending.await?;
                return Ok(());
            }
            if open_client(sending.as_mut(), &mut from_peer).await? {
                return Ok(());
            }
            drop(sending);
        }
    }
    // The client has its reply and that reply's end, so it is closed, not
    // reset, even at the limit: a slow one may still be reading.
    let _left = finishes(&mut from_client, LINGER).await;
    Err(tunnel_stream::closed_before_the_caller_finished())
}

pub fn forward(
    directory: &Path,
    listen: &str,
    peer: &str,
    service: &str,
    json: bool,
    output: &mut dyn Write,
    error: &mut dyn Write,
) -> ExitCode {
    let prepared = (|| {
        let address = loopback_listen(listen)?;
        let name = ServiceName::new(service).map_err(|_| "service name is invalid")?;
        let target = cli_control::resolve_peer_node(directory, peer)?;
        let runtime = transport::build_runtime().map_err(|_| "service transport runtime setup failed")?;
        let listener = runtime
            .block_on(TcpListener::bind(address))
            .map_err(|_| format!("could not listen on {address}; is the port already in use?"))?;
        Ok::<_, String>((address, name, target, runtime, listener))
    })();
    let (address, name, target, runtime, listener) = match prepared {
        Ok(prepared) => prepared,
        Err(message) => return render_error(json, &message, output, error),
    };
    let ready = if json {
        render_json(
            &serde_json::json!({
                "schema": "supgang.forward/v1",
                "status": "listening",
                "listen": address.to_string(),
                "peer": peer,
                "service": name.as_str(),
            }),
            output,
            error,
        )
    } else if writeln!(
        output,
        "Forwarding {address} to {peer} service {}. Press Ctrl-C to stop.",
        name.as_str()
    )
    .is_ok()
    {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    };
    if ready != ExitCode::SUCCESS {
        return ready;
    }
    let _flushed = output.flush();
    runtime.block_on(serve(
        listener,
        directory.to_path_buf(),
        target,
        tunnel_policy::encoded_name(&name),
        // Stopped either way, clients whose reply has not ended are reset.
        crate::cli_ssh_agent::shutdown(),
        |message| {
            // Reasons are fixed service messages; no peer address is included.
            let _written = writeln!(std::io::stderr(), "supgang forward: {message}");
        },
    ));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests;
