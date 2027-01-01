# slice-underlay (netlab-hooks)

Fork-only hook crate: per-device underlay for Android socket protection
(`VpnService.protect`), host network-state generations, guarded TCP/UDP
sockets, and portmap probe/lease decisions. Default construction is the
platform behaviour; a managed instance starts offline until the host
publishes a network-up event. Not part of upstream tailscale-rs.
