use super::{NetworkState, Underlay, denied, stale};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    panic::{AssertUnwindSafe, catch_unwind},
    pin::{Pin, pin},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpSocket, UdpSocket},
};
use tokio_stream::{Stream, wrappers::WatchStream};

#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(unix)]
/// Borrowed OS socket handle passed to the protect hook.
pub type SocketHandle<'a> = std::os::fd::BorrowedFd<'a>;
#[cfg(windows)]
use std::os::windows::io::AsSocket;
#[cfg(windows)]
/// Borrowed OS socket handle passed to the protect hook.
pub type SocketHandle<'a> = std::os::windows::io::BorrowedSocket<'a>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Socket protocol being protected.
pub enum SocketKind {
    /// TCP socket.
    Tcp,
    /// UDP socket.
    Udp,
}

/// Synchronous only. Never retain or close the borrowed descriptor. Returning
/// false (including a platform exception) rejects this socket before use.
pub trait ProtectHook: Send + Sync {
    /// Protect one socket before use; error rejects the socket.
    fn protect(&self, socket: SocketHandle<'_>, kind: SocketKind, epoch: u64) -> bool;
}

/// An embedding application's already protected control transport.
pub trait ControlStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ControlStream for T {}

/// A single host dial operation. Errors are terminal for this attempt.
pub type ControlDial<'a> =
    Pin<Box<dyn Future<Output = io::Result<Box<dyn ControlStream>>> + Send + 'a>>;

/// Host TLS dial parameters. A profile is an opaque host-owned index.
pub struct DerpTarget<'a> {
    /// Server authority.
    pub host: &'a str,
    /// HTTPS port.
    pub port: u16,
    /// Certificate name from the map.
    pub name: &'a str,
    /// Host-owned TLS profile, if required.
    pub profile: Option<usize>,
    /// Addresses explicitly supplied by the map.
    pub fixed: Vec<IpAddr>,
    /// Whether DNS is permitted for IPv4 and IPv6 respectively.
    pub dns: [bool; 2],
}

/// A host-validated TLS stream and the address selected by the dialer.
pub type DerpDial<'a> =
    Pin<Box<dyn Future<Output = io::Result<(Box<dyn ControlStream>, SocketAddr)>> + Send + 'a>>;

/// Async datagram operation scoped to one peer binding.
pub type PeerIo<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// Host-provided datagram association with no local port to advertise.
pub trait PeerTunnel: Send + Sync {
    /// Deliver a datagram, preserving its destination.
    fn send<'a>(&'a self, data: &'a [u8], peer: SocketAddr) -> PeerIo<'a, ()>;
    /// Return one datagram and its source.
    fn recv(&self) -> PeerIo<'_, (Vec<u8>, SocketAddr)>;
}

/// Either a protected socket or a host association.
pub enum PeerBinding {
    /// A host-created, protected socket.
    Socket(UdpSocket),
    /// A datagram association.
    Tunnel(Box<dyn PeerTunnel>),
}

/// Host DNS resolution on the underlying network.
pub trait Resolver: Send + Sync {
    /// Override peer UDP only. A failed override never falls back to a socket.
    fn bind_peer(&self, _local: SocketAddr) -> Option<io::Result<PeerBinding>> {
        None
    }
    /// Optional host-verified DERP transport, including latency measurements.
    fn dial_derp<'a>(&'a self, _target: DerpTarget<'a>) -> Option<DerpDial<'a>> {
        None
    }
    /// Resolve DERP probe names independently of the control plane.
    fn resolve_derp<'a>(&'a self, host: &'a str, epoch: u64) -> PeerIo<'a, Vec<IpAddr>> {
        self.resolve(host, epoch)
    }

    /// Override only control-plane TCP, including key discovery and planned dials.
    fn dial_control<'a>(&'a self, _host: &'a str, _port: u16) -> Option<ControlDial<'a>> {
        None
    }

    /// Resolve `host`:`port` to socket addresses.
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        epoch: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>>;
}

pub(crate) struct Platform;
impl ProtectHook for Platform {
    /// Protect one socket before use; error rejects the socket.
    fn protect(&self, _: SocketHandle<'_>, _: SocketKind, _: u64) -> bool {
        !cfg!(target_os = "android")
    }
}
impl Resolver for Platform {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        _: u64,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            #[cfg(target_os = "android")]
            {
                let _ = host;
                Err(denied())
            }
            #[cfg(not(target_os = "android"))]
            {
                Ok(tokio::net::lookup_host((host, 0))
                    .await?
                    .map(|a| a.ip())
                    .collect())
            }
        })
    }
}

impl Underlay {
    fn lease(&self) -> io::Result<u64> {
        self.check_configured()?;
        let s = self.state();
        s.online.then_some(s.epoch).ok_or_else(stale)
    }

    // Linearize the nonblocking syscall with event publication. Never hold a
    // watch borrow across an await, a DNS lookup or a call into the host.
    fn admit<T>(&self, epoch: u64, f: impl FnOnce() -> T) -> io::Result<T> {
        let state = self.0.state.borrow();
        if !state.online || state.epoch != epoch {
            return Err(stale());
        }
        Ok(f())
    }

    fn prepare(&self, fd: SocketHandle<'_>, kind: SocketKind, epoch: u64) -> io::Result<()> {
        self.admit(epoch, || ())?;
        let ok = catch_unwind(AssertUnwindSafe(|| self.0.hook.protect(fd, kind, epoch)))
            .unwrap_or(false);
        if !ok {
            self.0.denied.send_modify(|last| {
                *last = Some(last.unwrap_or(0).max(epoch));
            });
            tracing::error!(?kind, epoch, "socket protection failed");
            return Err(denied());
        }
        self.admit(epoch, || ())
    }

    async fn addresses(&self, host: &str, port: u16, epoch: u64) -> io::Result<Vec<SocketAddr>> {
        let literal = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = literal.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let ips = tokio::select! {
            biased;
            _ = self.invalidated(epoch) => return Err(stale()),
            ips = self.0.resolver.resolve(host, epoch) => ips?,
        };
        self.admit(epoch, || ())?;
        if ips.is_empty() {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    /// Resolve through the host resolver for this generation.
    pub async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        self.addresses(host, port, self.lease()?).await
    }

    /// Resolve DERP probe addresses on the current generation.
    pub async fn resolve_derp(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let epoch = self.lease()?;
        let ips = tokio::select! {
            biased;
            _ = self.invalidated(epoch) => return Err(stale()),
            result = self.0.resolver.resolve_derp(host, epoch) => result?,
        };
        self.admit(epoch, || {
            ips.into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect()
        })
    }

    /// Use a host TLS connection if provided. Never retry a failed hook locally.
    pub async fn connect_derp(&self, target: DerpTarget<'_>) -> io::Result<Option<GuardedTcp>> {
        let epoch = self.lease()?;
        let required = target.profile.is_some();
        let Some(dial) = self.0.resolver.dial_derp(target) else {
            return if required { Err(denied()) } else { Ok(None) };
        };
        let (stream, addr) = tokio::select! {
            biased;
            _ = self.invalidated(epoch) => return Err(stale()),
            result = dial => result?,
        };
        self.guard(stream, Some(addr), epoch).map(Some)
    }

    /// Select a peer-only binding. Other UDP uses always retain bind_udp.
    pub fn bind_peer(&self, local: SocketAddr) -> io::Result<PeerUdp> {
        let epoch = self.lease()?;
        let binding = match self.0.resolver.bind_peer(local) {
            None => return self.bind_udp(local).map(PeerUdp::Direct),
            Some(result) => result?,
        };
        self.admit(epoch, || match binding {
            PeerBinding::Socket(socket) => PeerUdp::Direct(GuardedUdp {
                socket,
                network: self.clone(),
                epoch,
            }),
            PeerBinding::Tunnel(io) => PeerUdp::Tunnel(io, self.clone(), epoch),
        })
    }

    /// Route all control traffic through the optional instance transport.
    pub async fn connect_control(&self, host: &str, port: u16) -> io::Result<GuardedTcp> {
        let epoch = self.lease()?;
        let Some(dial) = self.0.resolver.dial_control(host, port) else {
            return self.connect(host, port).await;
        };
        let stream = tokio::select! {
            biased;
            _ = self.invalidated(epoch) => return Err(stale()),
            conn = dial => conn?,
        };
        self.guard(stream, None, epoch)
    }

    /// Resolve and connect a guarded TCP stream.
    pub async fn connect(&self, host: &str, port: u16) -> io::Result<GuardedTcp> {
        let epoch = self.lease()?;
        let mut last = io::ErrorKind::AddrNotAvailable.into();
        for peer in self.addresses(host, port, epoch).await? {
            match self.dial(peer, epoch).await {
                Ok(conn) => return Ok(conn),
                Err(e)
                    if e.kind() == io::ErrorKind::PermissionDenied
                        || e.kind() == io::ErrorKind::NetworkDown =>
                {
                    return Err(e);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Connect a guarded TCP stream to `peer`.
    pub async fn connect_addr(&self, peer: SocketAddr) -> io::Result<GuardedTcp> {
        self.dial(peer, self.lease()?).await
    }

    async fn dial(&self, peer: SocketAddr, epoch: u64) -> io::Result<GuardedTcp> {
        let socket = if peer.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        #[cfg(unix)]
        self.prepare(socket.as_fd(), SocketKind::Tcp, epoch)?;
        #[cfg(windows)]
        self.prepare(socket.as_socket(), SocketKind::Tcp, epoch)?;
        let mut opening = pin!(socket.connect(peer));
        let stream = tokio::select! {
            biased;
            _ = self.invalidated(epoch) => return Err(stale()),
            conn = std::future::poll_fn(|cx| self.admit(epoch, || opening.as_mut().poll(cx))?) => conn?,
        };
        let addr = stream.peer_addr()?;
        self.guard(Box::new(stream), Some(addr), epoch)
    }

    fn guard(
        &self,
        stream: Box<dyn ControlStream>,
        peer: Option<SocketAddr>,
        epoch: u64,
    ) -> io::Result<GuardedTcp> {
        let reads = WatchStream::from_changes(self.subscribe());
        let writes = WatchStream::from_changes(self.subscribe());
        self.admit(epoch, || GuardedTcp {
            stream,
            peer,
            epoch,
            network: self.clone(),
            reads,
            writes,
        })
    }

    /// Determine the route-selected source for PCP without sending a packet.
    /// The route query gets the same pre-connect protection as UDP traffic.
    pub fn source_for(&self, peer: SocketAddr) -> io::Result<IpAddr> {
        let epoch = self.lease()?;
        let socket = Socket::new(Domain::for_address(peer), Type::DGRAM, Some(Protocol::UDP))?;
        #[cfg(unix)]
        self.prepare(socket.as_fd(), SocketKind::Udp, epoch)?;
        #[cfg(windows)]
        self.prepare(socket.as_socket(), SocketKind::Udp, epoch)?;
        self.admit(epoch, || socket.connect(&peer.into()))??;
        socket
            .local_addr()?
            .as_socket()
            .map(|s| s.ip())
            .ok_or_else(stale)
    }

    /// Bind a guarded UDP socket.
    pub fn bind_udp(&self, local: SocketAddr) -> io::Result<GuardedUdp> {
        let epoch = self.lease()?;
        let socket = Socket::new(Domain::for_address(local), Type::DGRAM, Some(Protocol::UDP))?;
        // IPv4 and IPv6 are owned by distinct actors' socket slots.
        if local.is_ipv6() && local.port() != 0 {
            socket.set_only_v6(true)?;
        }
        socket.set_nonblocking(true)?;
        #[cfg(unix)]
        self.prepare(socket.as_fd(), SocketKind::Udp, epoch)?;
        #[cfg(windows)]
        self.prepare(socket.as_socket(), SocketKind::Udp, epoch)?;
        self.admit(epoch, || socket.bind(&local.into()))??;
        Ok(GuardedUdp {
            socket: UdpSocket::from_std(socket.into())?,
            network: self.clone(),
            epoch,
        })
    }
}

/// Keep invalidation active in HTTP/TLS drivers, including split read/write tasks.
pub struct GuardedTcp {
    stream: Box<dyn ControlStream>,
    peer: Option<SocketAddr>,
    network: Underlay,
    epoch: u64,
    reads: WatchStream<NetworkState>,
    writes: WatchStream<NetworkState>,
}

impl std::fmt::Debug for GuardedTcp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardedTcp")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}
impl GuardedTcp {
    /// Peer address of the guarded stream.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.peer.ok_or_else(|| io::ErrorKind::Unsupported.into())
    }
    fn poll_io<T>(
        &mut self,
        cx: &mut Context<'_>,
        write: bool,
        f: impl FnOnce(Pin<&mut dyn ControlStream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let signal = if write {
            &mut self.writes
        } else {
            &mut self.reads
        };
        if Pin::new(signal).poll_next(cx).is_ready() {
            return Poll::Ready(Err(stale()));
        }
        self.network
            .admit(self.epoch, || f(Pin::new(&mut *self.stream), cx))?
    }
}
impl AsyncRead for GuardedTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_io(cx, false, |s, c| s.poll_read(c, buf))
    }
}
impl AsyncWrite for GuardedTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_io(cx, true, |s, c| s.poll_write(c, buf))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(cx, true, |s, c| s.poll_flush(c))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_io(cx, true, |s, c| s.poll_shutdown(c))
    }
}

#[derive(Debug)]
/// UDP socket bound under the current network generation.
pub struct GuardedUdp {
    socket: UdpSocket,
    network: Underlay,
    epoch: u64,
}

impl GuardedUdp {
    /// Generation this socket was bound in.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    /// Local address of the guarded socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    /// Wait until readable or the generation is invalidated.
    pub async fn readable(&self) -> io::Result<()> {
        tokio::select! {
            biased;
            _ = self.network.invalidated(self.epoch) => Err(stale()),
            r = self.socket.readable() => r,
        }
    }
    /// Non-blocking receive.
    pub fn try_recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.network
            .admit(self.epoch, || self.socket.try_recv_from(buf))?
    }
    /// Send one datagram.
    pub async fn send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        loop {
            tokio::select! {
                biased;
                _ = self.network.invalidated(self.epoch) => return Err(stale()),
                r = self.socket.writable() => r?,
            }
            match self
                .network
                .admit(self.epoch, || self.socket.try_send_to(data, peer))?
            {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
    }
}

/// Peer datagrams follow the same generation as the built-in sockets.
pub enum PeerUdp {
    /// An ordinary socket.
    Direct(GuardedUdp),
    /// An association owned by the host.
    Tunnel(Box<dyn PeerTunnel>, Underlay, u64),
}

impl PeerUdp {
    /// Current binding generation.
    pub fn epoch(&self) -> u64 {
        match self {
            Self::Direct(s) => s.epoch(),
            Self::Tunnel(_, _, e) => *e,
        }
    }
    /// Only a physical socket has a local port.
    pub fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        match self {
            Self::Direct(s) => s.local_addr().map(Some),
            Self::Tunnel(..) => Ok(None),
        }
    }
    /// Send in this generation only.
    pub async fn send_to(&self, data: &[u8], addr: SocketAddr) -> io::Result<usize> {
        match self {
            Self::Direct(s) => s.send_to(data, addr).await,
            Self::Tunnel(io, network, epoch) => tokio::select! {
                biased;
                _ = network.invalidated(*epoch) => Err(stale()),
                result = io.send(data, addr) => result.and_then(|()| network.admit(*epoch, || data.len())),
            },
        }
    }
}

#[cfg(test)]
mod control_tests {
    use super::*;
    use crate::NetworkEvent;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    struct Host;

    struct Association;
    impl PeerTunnel for Association {
        fn send<'a>(&'a self, _: &'a [u8], _: SocketAddr) -> PeerIo<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn recv(&self) -> PeerIo<'_, (Vec<u8>, SocketAddr)> {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test]
    async fn peer_only_binding_and_required_tls_are_fail_closed() {
        let net = Underlay::new(Arc::new(Platform), Arc::new(Host));
        net.publish(1, NetworkEvent::Up).unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], 443));
        let sock = net.bind_peer(addr).unwrap();
        assert!(sock.local_addr().unwrap().is_none());
        assert_eq!(sock.send_to(b"one", addr).await.unwrap(), 3);
        let target = DerpTarget {
            host: "example.invalid",
            port: 443,
            name: "example.invalid",
            profile: Some(1),
            dns: [true, true],
            fixed: vec![],
        };
        assert_eq!(
            net.connect_derp(target).await.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        net.publish(2, NetworkEvent::DefaultChanged).unwrap();
        assert_eq!(
            sock.send_to(b"two", addr).await.unwrap_err().kind(),
            io::ErrorKind::NetworkDown
        );
    }
    impl Resolver for Host {
        fn bind_peer(&self, _: SocketAddr) -> Option<io::Result<PeerBinding>> {
            Some(Ok(PeerBinding::Tunnel(Box::new(Association))))
        }
        fn resolve<'a>(
            &'a self,
            _: &'a str,
            _: u64,
        ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
            panic!("control must never fall back to DNS")
        }
        fn dial_control<'a>(&'a self, host: &'a str, port: u16) -> Option<ControlDial<'a>> {
            Some(Box::pin(async move {
                assert_eq!(port, 443);
                if host != "control.invalid" {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                let (one, mut other) = tokio::io::duplex(32);
                tokio::spawn(async move {
                    let mut data = [0; 3];
                    other.read_exact(&mut data).await.unwrap();
                    other.write_all(&data).await.unwrap();
                    std::future::pending::<()>().await;
                });
                Ok(Box::new(one) as Box<dyn ControlStream>)
            }))
        }
    }
    #[tokio::test]
    async fn control_stream_is_exclusive_and_bound_to_generation() {
        let net = Underlay::new(Arc::new(Platform), Arc::new(Host));
        net.publish(1, NetworkEvent::Up).unwrap();
        assert_eq!(
            net.connect_control("missing.invalid", 443)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::ConnectionRefused
        );
        let mut stream = net.connect_control("control.invalid", 443).await.unwrap();
        stream.write_all(b"abc").await.unwrap();
        let mut buf = [0; 3];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"abc");
        net.publish(2, NetworkEvent::Down).unwrap();
        net.publish(3, NetworkEvent::Up).unwrap();
        assert_eq!(
            stream.read(&mut buf).await.unwrap_err().kind(),
            io::ErrorKind::NetworkDown
        );
        assert_eq!(
            stream.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::NetworkDown
        );
    }
}
