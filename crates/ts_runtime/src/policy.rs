//! Per-runtime extension for experiments. No process-wide callbacks.
use std::{fmt::Debug, sync::Arc};

use ipnet::IpNet;
use ts_bart::{RoutingTable, Table};
use ts_control::Node;
use ts_dataplane::{DataPlane, overlay_router::outbound::RouteAction};
use ts_packetfilter::{Filter, PacketInfo, filter::CapIter};
use ts_transport::PeerId;

#[cfg(feature = "offline-node")]
pub use crate::dataplane::offline::Offline;

/// The selected subset of control-authorized routes. A block is a more
/// specific exception (for example the LAN inside an exit default).
#[derive(Default)]
pub struct Routes {
    /// One owner per prefix, used in both directions.
    pub forward: Vec<(IpNet, PeerId)>,
    /// Additional destinations excluded from the overlay.
    pub block: Vec<IpNet>,
}

pub use ts_dataplane::{FlowPolicy, FlowRoute};

/// Return path through this device's normal overlay router and WireGuard peers.
/// A retained handle never keeps the data plane alive.
#[derive(Clone)]
pub struct OverlayOutput(
    pub(crate) ts_transport::OverlayTransportId,
    pub(crate) tokio::sync::mpsc::WeakUnboundedSender<ts_dataplane::async_tokio::FromOverlay>,
);

impl OverlayOutput {
    /// Queue a complete IP packet. Returns false after shutdown.
    pub fn send(&self, packet: Vec<u8>) -> bool {
        self.1
            .upgrade()
            .is_some_and(|tx| tx.send((self.0, vec![packet.into()])).is_ok())
    }
}

/// Implementations must not block on I/O or call back into the runtime.
pub trait NodePolicy: Debug + Send + Sync {
    /// Attach a weak outbound handle before the first inbound packet.
    fn overlay_ready(&self, _output: OverlayOutput) {}
    /// Observe a packet emitted by the built-in stack for flow demultiplexing.
    fn stack_output(&self, _packet: &[u8]) {}
    /// Optionally project the first map and each subsequent DERP replacement.
    fn derp_map(&self, _map: &mut Option<ts_control::DerpMap>, _first: bool) {}
    /// Optional instance preference, independent of latency observations.
    fn home_derp(&self) -> Option<ts_derp::RegionId> {
        None
    }
    /// Fill per-device host metadata on each outgoing map request.
    fn host_info<'a>(&'a self, _info: &mut ts_control::HostInfo<'a>) {}
    /// Borrow one incoming control frame, without retaining its transport buffer.
    fn observe_map(&self, _frame: &ts_control::MapResponse<'_>, _first: bool) {}
    /// Registered control connection, restricted to DNS TXT updates.
    fn dns_writer(&self, _writer: ts_control::client::DnsWriter) {}
    /// Optional per-packet default route decisions and traffic observations.
    fn flow_policy(&self) -> Option<Arc<dyn FlowPolicy>> {
        None
    }
    /// Offer an authenticated, filtered packet before the built-in stack.
    /// Returning true consumes it. Never called on raw underlay traffic.
    fn intercept(&self, _packet: &[u8], _output: &OverlayOutput) -> bool {
        false
    }
    /// An authenticated Disco allocation request body. Return the response
    /// body, if authorized. The SDK owns encryption and the return path.
    fn allocate_relay(&self, _sender: [u8; 32], _body: &[u8]) -> Option<Vec<u8>> {
        None
    }
    /// Optional native endpoint hooks. Unmodified SDK clients use the defaults.
    fn listen_port(&self) -> u16 {
        0
    }
    /// Offer the real bound UDP port to the instance mapper.
    fn map_port(
        &self,
        _network: slice_underlay::Underlay,
        _port: u16,
    ) -> Option<tokio::sync::watch::Receiver<Option<std::net::SocketAddr>>> {
        None
    }
    /// Replace the current DNS view.
    fn dns(&self, _view: ts_control::DnsView) {}
    /// Include online exits when discovering paths.
    fn probe_exits(&self) -> bool {
        false
    }
    /// Called with the data plane locked. Return true to refresh routes.
    fn rtt(&self, _peer: &Node, _sample: Option<std::time::Duration>) -> bool {
        false
    }
    /// A missing self update retains the last one. Peers are always a full view.
    fn rebuild(&self, local: Option<&Node>, peers: &[(PeerId, &Node)]) -> Routes;
    /// Additional inbound check after the control plane filter.
    fn allow(&self, packet: &PacketInfo) -> bool;
}

pub(crate) fn install(
    dp: &mut DataPlane,
    policy: &dyn NodePolicy,
    local: Option<&Node>,
    peers: &[(PeerId, &Node)],
) {
    let routes = policy.rebuild(local, peers);
    let mut outbound = Table::default();
    let mut sources = Table::default();
    // Never let an application grant a peer an unapproved source prefix.
    let authorized: std::collections::HashSet<_> = peers
        .iter()
        .flat_map(|(id, node)| {
            node.accepted_routes
                .iter()
                .map(move |net| (net.trunc(), *id))
        })
        .collect();
    let mut protected = Table::default();
    for (prefix, id) in routes.forward {
        if authorized.contains(&(prefix, id)) {
            if prefix.prefix_len() != 0 {
                protected.insert(prefix, true);
            }
            outbound.insert(prefix, RouteAction::Wireguard(id));
            sources.insert(prefix, id);
        }
    }
    for prefix in routes.block {
        protected.insert(prefix, true);
        outbound.insert(prefix, RouteAction::Drop);
    }
    dp.flows = policy.flow_policy().map(|policy| ts_dataplane::FlowHooks {
        policy,
        protected,
        defaults: authorized
            .into_iter()
            .filter(|(net, _)| net.prefix_len() == 0)
            .map(|(net, id)| (id, net.addr().is_ipv6()))
            .collect(),
    });
    dp.or_out.swap(outbound);
    dp.src_filter_in = Arc::new(sources);
}

pub(crate) struct Intersection(pub Arc<dyn Filter + Send + Sync>, pub Arc<dyn NodePolicy>);

impl Filter for Intersection {
    fn match_for(&self, packet: &PacketInfo, caps: CapIter) -> Option<&str> {
        self.0
            .match_for(packet, caps)
            .filter(|_| self.1.allow(packet))
    }
}
