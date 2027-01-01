//! Per-device underlay. A new host bridge starts offline. Only a newer Up can
//! restore connectivity. Generations invalidate outstanding DNS, TCP and UDP.
pub mod portmap;
mod sockets;
pub use portmap::{PortmapAction, PortmapEvent, PortmapState, Protocol};
pub use sockets::{
    ControlDial, ControlStream, DerpDial, DerpTarget, GuardedTcp, GuardedUdp, PeerBinding, PeerIo,
    PeerTunnel, PeerUdp, ProtectHook, Resolver, SocketHandle, SocketKind,
};
use std::{
    io,
    sync::{Arc, Mutex},
};
use tokio::sync::watch;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
/// Host network event, serialized by the platform bridge.
pub enum NetworkEvent {
    /// Network is up.
    Up = 1,
    /// Network is down.
    Down = 2,
    /// Default network changed.
    DefaultChanged = 3,
    /// DNS servers changed.
    DnsChanged = 4,
}

impl TryFrom<i32> for NetworkEvent {
    type Error = io::Error;
    fn try_from(code: i32) -> io::Result<Self> {
        match code {
            1 => Ok(Self::Up),
            2 => Ok(Self::Down),
            3 => Ok(Self::DefaultChanged),
            4 => Ok(Self::DnsChanged),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown network event",
            )),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Snapshot of host network state at a generation.
pub struct NetworkState {
    /// Monotonic host sequence number.
    pub epoch: u64,
    /// Last host event.
    pub event: NetworkEvent,
    /// Whether connectivity is currently available.
    pub online: bool,
    /// Whether the underlay is closed.
    pub closed: bool,
}

/// Host supplies serialized events. Sequence numbers must be positive and
/// increase for every new snapshot, even across a loss of connectivity.
pub trait NetworkEventSource {
    /// Next serialized host event, or `None` when the source ends.
    fn next_event(&mut self) -> impl Future<Output = Option<(u64, NetworkEvent)>> + Send;
}

impl NetworkEventSource for tokio::sync::mpsc::Receiver<(u64, NetworkEvent)> {
    async fn next_event(&mut self) -> Option<(u64, NetworkEvent)> {
        self.recv().await
    }
}

#[derive(Default)]
struct Control {
    mapping: PortmapState,
}

struct Inner {
    state: watch::Sender<NetworkState>,
    denied: watch::Sender<Option<u64>>,
    control: Mutex<Control>,
    hook: Arc<dyn ProtectHook>,
    resolver: Arc<dyn Resolver>,
    managed: bool,
}

/// Clone this handle for the Device, its independent cleanup client and the host.
#[derive(Clone)]
pub struct Underlay(Arc<Inner>);

impl std::fmt::Debug for Underlay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Underlay")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl Default for Underlay {
    fn default() -> Self {
        Self::build(
            Arc::new(sockets::Platform),
            Arc::new(sockets::Platform),
            false,
        )
    }
}

fn stale() -> io::Error {
    io::Error::new(
        io::ErrorKind::NetworkDown,
        "underlay offline or generation expired",
    )
}
fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "socket protection failed")
}

impl Underlay {
    /// Managed underlay: starts offline until the host publishes up.
    pub fn new(hook: Arc<dyn ProtectHook>, resolver: Arc<dyn Resolver>) -> Self {
        Self::build(hook, resolver, true)
    }

    fn build(hook: Arc<dyn ProtectHook>, resolver: Arc<dyn Resolver>, managed: bool) -> Self {
        let online = !managed && !cfg!(target_os = "android");
        let state = watch::channel(NetworkState {
            epoch: 0,
            event: if online {
                NetworkEvent::Up
            } else {
                NetworkEvent::Down
            },
            online,
            closed: false,
        })
        .0;
        Self(Arc::new(Inner {
            state,
            denied: watch::channel(None).0,
            control: Mutex::new(Control::default()),
            hook,
            resolver,
            managed,
        }))
    }

    /// Whether the host drives network state for this instance.
    pub fn managed(&self) -> bool {
        self.0.managed
    }
    /// Current network snapshot.
    pub fn state(&self) -> NetworkState {
        *self.0.state.borrow()
    }
    /// Watch network snapshots.
    pub fn subscribe(&self) -> watch::Receiver<NetworkState> {
        self.0.state.subscribe()
    }
    /// Error if a managed instance has no host event source yet.
    pub fn check_configured(&self) -> io::Result<()> {
        if cfg!(target_os = "android") && !self.managed() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Android requires a host underlay",
            ));
        }
        if self.state().closed {
            return Err(stale());
        }
        Ok(())
    }

    /// Accepted epochs replace the complete snapshot. The watch channel can
    /// coalesce bursts, but a lost Down still invalidates every old lease.
    /// Return mapping work synchronously so a Release never gets coalesced.
    pub fn publish(&self, epoch: u64, event: NetworkEvent) -> io::Result<Vec<PortmapAction>> {
        if !self.managed() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let mut control = self.0.control.lock().map_err(|_| stale())?;
        let old = self.state();
        if old.closed || epoch <= old.epoch {
            return Err(stale());
        }
        let online = match event {
            NetworkEvent::Up => true,
            NetworkEvent::Down => false,
            _ => old.online,
        };
        let (mapping, actions) = if online {
            portmap::step(control.mapping, PortmapEvent::NetworkChanged, 0)
        } else {
            let release = control.mapping.active.map(|_| PortmapAction::Release);
            (PortmapState::default(), release.into_iter().collect())
        };
        control.mapping = mapping;
        self.0.state.send_replace(NetworkState {
            epoch,
            event,
            online,
            closed: false,
        });
        Ok(actions)
    }

    /// Complete a scheduled action only on its originating network. None fires
    /// the current retry timer. Network changes must come through publish().
    pub fn portmap(
        &self,
        epoch: u64,
        result: Option<PortmapEvent>,
    ) -> io::Result<Vec<PortmapAction>> {
        let mut control = self.0.control.lock().map_err(|_| stale())?;
        let state = self.state();
        if !self.managed() || !state.online || epoch != state.epoch {
            return Err(stale());
        }
        let (next, work) = match result {
            Some(PortmapEvent::NetworkChanged) => return Err(io::ErrorKind::InvalidInput.into()),
            Some(event) => portmap::step(control.mapping, event, 0),
            None => portmap::retry_due(control.mapping),
        };
        control.mapping = next;
        Ok(work)
    }

    /// Pull-based alternative to publish(). End of stream or cancellation
    /// revokes the instance. The callback must enqueue work without blocking.
    pub async fn drive(
        &self,
        mut source: impl NetworkEventSource,
        mut dispatch: impl FnMut(u64, Vec<PortmapAction>),
    ) {
        struct Revoke<'a>(&'a Underlay);
        impl Drop for Revoke<'_> {
            fn drop(&mut self) {
                self.0.close();
            }
        }
        let _revoke = Revoke(self);
        let mut changes = self.subscribe();
        loop {
            tokio::select! {
                biased;
                _ = changes.wait_for(|s| s.closed) => break,
                item = source.next_event() => match item {
                    None => break,
                    Some((epoch, event)) => if let Ok(work) = self.publish(epoch, event) {
                        dispatch(epoch, work);
                    },
                }
            }
        }
    }

    /// Close the underlay; outstanding operations fail.
    pub fn close(&self) {
        let mut control = self.0.control.lock().unwrap_or_else(|e| e.into_inner());
        control.mapping = PortmapState::default();
        self.0.state.send_if_modified(|s| {
            if s.closed {
                return false;
            }
            s.online = false;
            s.event = NetworkEvent::Down;
            s.closed = true;
            true
        });
    }

    /// Generation of the last socket-protect failure, if any.
    pub fn last_protect_failure(&self) -> Option<u64> {
        *self.0.denied.borrow()
    }

    /// During startup an actor may fail before it has registered. Propagate
    /// the original protection failure without waiting for a supervisor retry.
    pub async fn startup_failure(&self) -> io::Error {
        let mut changes = self.subscribe();
        let mut failures = self.0.denied.subscribe();
        loop {
            let state = *changes.borrow_and_update();
            if state.closed {
                return stale();
            }
            if state.online && *failures.borrow_and_update() == Some(state.epoch) {
                return denied();
            }
            tokio::select! {
                _ = changes.changed() => {},
                _ = failures.changed() => { failures.borrow_and_update(); },
            }
        }
    }

    /// Wait until online; error if closed or protect failed.
    pub async fn online(&self) -> io::Result<NetworkState> {
        self.check_configured()?;
        let mut rx = self.subscribe();
        let s = *rx
            .wait_for(|s| s.online || s.closed)
            .await
            .map_err(|_| stale())?;
        if s.online { Ok(s) } else { Err(stale()) }
    }

    /// Wait until `epoch` is no longer the current generation.
    pub async fn invalidated(&self, epoch: u64) {
        let mut rx = self.subscribe();
        drop(rx.wait_for(|s| s.epoch != epoch || !s.online).await);
    }
}
