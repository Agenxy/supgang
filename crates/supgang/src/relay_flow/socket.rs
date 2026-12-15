//! A virtual UDP socket that carries one end's QUIC packets over a relayed
//! byte stream, so the end members run an ordinary Supgang session through a
//! relay that sees only ciphertext.
//!
//! Each relayed flow has a synthetic peer address in the RFC 6666 discard
//! prefix `100::/64`. It is local bookkeeping only: never signed, gossiped,
//! stored, or printed.

use std::{
    collections::BTreeMap,
    fmt,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, PoisonError, Weak},
    task::{Context, Poll},
};

use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    sync::mpsc,
};

use crate::ids::NodeId;

/// Largest QUIC packet carried in one frame.
pub const MAX_PACKET_BYTES: usize = 1452;
/// Packets queued per flow in each direction; overflow is dropped as loss.
pub const FLOW_QUEUE_PACKETS: usize = 64;
/// Concurrent flows one virtual socket carries.
pub const MAX_SOCKET_FLOWS: usize = 8;

/// The synthetic address of one relayed flow.
#[must_use]
pub const fn flow_address(index: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, index)), 1)
}

/// Whether an address is a relayed flow's synthetic address.
#[must_use]
pub fn is_flow_address(address: SocketAddr) -> bool {
    matches!(address.ip().to_canonical(), IpAddr::V6(v6) if v6.segments().get(..4) == Some(&[0x0100, 0, 0, 0]))
}

struct Inbound {
    source: SocketAddr,
    packet: Vec<u8>,
}

struct Flow {
    packets: mpsc::Sender<Vec<u8>>,
    relay: NodeId,
}

struct State {
    flows: BTreeMap<SocketAddr, Flow>,
    next_index: u16,
}

/// One end's virtual socket, shared by all of its relayed flows.
pub struct RelaySocket {
    state: Mutex<State>,
    inbound_sender: mpsc::Sender<Inbound>,
    inbound: Mutex<mpsc::Receiver<Inbound>>,
}

impl fmt::Debug for RelaySocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("RelaySocket").finish_non_exhaustive()
    }
}

impl RelaySocket {
    /// A socket with no flows.
    #[must_use]
    pub fn new() -> Arc<Self> {
        let (inbound_sender, inbound) = mpsc::channel(FLOW_QUEUE_PACKETS.saturating_mul(MAX_SOCKET_FLOWS));
        Arc::new(Self {
            state: Mutex::new(State {
                flows: BTreeMap::new(),
                next_index: 1,
            }),
            inbound_sender,
            inbound: Mutex::new(inbound),
        })
    }

    /// Attaches one relayed byte stream through `relay` as a new flow and
    /// returns its synthetic address. `guard` is held until the flow ends, so
    /// a budget permit is released exactly then. The pumps end when either
    /// stream half ends or the flow is detached.
    ///
    /// # Errors
    ///
    /// Refuses a flow beyond [`MAX_SOCKET_FLOWS`].
    pub fn attach<R, W, G>(self: &Arc<Self>, reader: R, writer: W, relay: NodeId, guard: G) -> io::Result<SocketAddr>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
        G: Send + 'static,
    {
        let (packets, receiver) = mpsc::channel(FLOW_QUEUE_PACKETS);
        let address = {
            let mut state = self.lock();
            state.flows.retain(|_, flow| !flow.packets.is_closed());
            if state.flows.len() >= MAX_SOCKET_FLOWS {
                return Err(io::Error::other("relay socket flow limit reached"));
            }
            let mut address = flow_address(state.next_index);
            while state.flows.contains_key(&address) {
                state.next_index = state.next_index.wrapping_add(1).max(1);
                address = flow_address(state.next_index);
            }
            state.next_index = state.next_index.wrapping_add(1).max(1);
            state.flows.insert(address, Flow { packets, relay });
            address
        };
        let socket = Arc::downgrade(self);
        tokio::spawn(write_frames(writer, receiver));
        tokio::spawn(async move {
            read_frames(reader, address, &socket).await;
            if let Some(socket) = socket.upgrade() {
                socket.detach(address);
            }
            drop(guard);
        });
        Ok(address)
    }

    /// Ends one flow: its outgoing pump finishes the relayed stream.
    pub fn detach(&self, address: SocketAddr) {
        let _removed = self.lock().flows.remove(&address);
    }

    /// The relay carrying the flow at `address`, while it is attached.
    #[must_use]
    pub fn relay_for(&self, address: SocketAddr) -> Option<NodeId> {
        self.lock().flows.get(&address).map(|flow| flow.relay)
    }

    /// Flows currently attached.
    #[must_use]
    pub fn flows(&self) -> usize {
        self.lock().flows.len()
    }

    /// Detaches the flow under `connection` once that connection closes, so
    /// a replaced or failed inner session frees its relayed stream at once.
    pub fn detach_when_closed(self: &Arc<Self>, connection: quinn::Connection) {
        let socket = Arc::downgrade(self);
        tokio::spawn(async move {
            let address = connection.remote_address();
            let _reason = connection.closed().await;
            if let Some(socket) = socket.upgrade() {
                socket.detach(address);
            }
        });
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn deliver(&self, received: Inbound) -> bool {
        // A full queue drops the packet; QUIC treats that as loss.
        !(self.inbound_sender.try_send(received).is_err() && self.inbound_sender.is_closed())
    }
}

async fn write_frames<W: AsyncWrite + Unpin>(mut writer: W, mut packets: mpsc::Receiver<Vec<u8>>) {
    while let Some(packet) = packets.recv().await {
        let Ok(length) = u16::try_from(packet.len()) else {
            continue;
        };
        if writer.write_all(&length.to_be_bytes()).await.is_err() || writer.write_all(&packet).await.is_err() {
            return;
        }
    }
    let _closed = writer.shutdown().await;
}

async fn read_frames<R: AsyncRead + Unpin>(mut reader: R, source: SocketAddr, socket: &Weak<RelaySocket>) {
    let mut length = [0_u8; 2];
    loop {
        if reader.read_exact(&mut length).await.is_err() {
            return;
        }
        let size = usize::from(u16::from_be_bytes(length));
        if size == 0 || size > MAX_PACKET_BYTES {
            return;
        }
        let mut packet = vec![0_u8; size];
        if reader.read_exact(&mut packet).await.is_err() {
            return;
        }
        let Some(socket) = socket.upgrade() else {
            return;
        };
        if socket.relay_for(source).is_none() || !socket.deliver(Inbound { source, packet }) {
            return;
        }
    }
}

#[derive(Debug)]
struct Writable;

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for RelaySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if transmit.segment_size.is_some() || transmit.contents.len() > MAX_PACKET_BYTES {
            return Err(io::Error::other("relayed packets are not segmented"));
        }
        let packets = self
            .lock()
            .flows
            .get(&transmit.destination)
            .map(|flow| flow.packets.clone());
        // An unknown or closed flow behaves as an unreachable address.
        if let Some(packets) = packets {
            let _dropped_when_full = packets.try_send(transmit.contents.to_vec());
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut inbound = self.inbound.lock().unwrap_or_else(PoisonError::into_inner);
        let Poll::Ready(received) = inbound.poll_recv(cx) else {
            return Poll::Pending;
        };
        drop(inbound);
        let Some(received) = received else {
            return Poll::Ready(Err(io::Error::other("relay socket closed")));
        };
        let buffer = bufs
            .first_mut()
            .ok_or_else(|| io::Error::other("missing receive buffer"))?;
        let metadata = meta
            .first_mut()
            .ok_or_else(|| io::Error::other("missing receive metadata"))?;
        let length = received.packet.len();
        buffer
            .get_mut(..length)
            .ok_or_else(|| io::Error::other("receive buffer too small"))?
            .copy_from_slice(&received.packet);
        *metadata = RecvMeta {
            addr: received.source,
            len: length,
            stride: length,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(flow_address(0))
    }

    fn may_fragment(&self) -> bool {
        false
    }
}
