# netlab-hooks branch

Thin fork of tailscale-rs for netlab-core (RsBox kernel), modelled on the
Felixardian/rustls `netlab-hooks` fork: track upstream **releases** only,
keep the hook surface minimal, rebase the hooks onto each new release tag.
Do not sync to upstream `main` between releases.

- Base: upstream tag `v0.8.1` (`b677521`).
- Consumer: netlab-core pins this branch by git rev in `[patch.crates-io]`
  for `tailscale` and **every** `ts_*` crate in its graph. Patching only
  the hooked crates splits type identity (fork-internal `ts_transport`
  vs crates.io `ts_transport`), so the whole SDK graph moves together.
- `kameo` is a separate upstream; its shutdown-tolerance patch remains
  vendored in netlab-core for now.

## Hook surface (diff vs v0.8.1)

1. **Shutdown tolerance** (`ts_runtime`, `ts_dataplane`, `ts_derp`):
   publish/send/ask failures during teardown log instead of panicking;
   worker/dial cancellation is distinguished from real panics (real panic
   payloads still propagate). Batches 122-129 in netlab-core.
2. **Per-device underlay** (`crates/netlab/slice-underlay`, fork-only crate):
   Android `VpnService.protect` hook, host network-state generations,
   guarded TCP/UDP, portmap decisions. Threaded through `tailscale`,
   `ts_runtime`, `ts_control`, `ts_derp`, `ts_netcheck` as
   `*_with_underlay` entry points. `Underlay::default()` is platform
   behaviour (online except on Android, where a managed instance must be
   published up by the host), so default construction is unchanged.
3. **Endpoint/node hooks** (`tailscale`, `ts_runtime`, `ts_control`):
   per-instance construction and startup errors, `offline-node` feature
   (`ts_runtime/src/offline.rs`), peer policy (`ts_runtime/src/policy.rs`),
   map-stream/register plumbing for the sing-box endpoint.

The hook code was transplanted byte-for-byte from the vendored forks that
previously lived in netlab-core `experiments/tailscale-slice/forks/`
(release archive + `shutdown.patch` + `node.patch` + `android.patch` +
`endpoint.patch`, in that order), so behaviour is identical to the
vendored build that passed the batch-134 live check.

4. **Host metadata and control frames**: optional per-device
   `NodePolicy::host_info` and `observe_map` callbacks. The latter borrows
   parsed frames with an opaque SSH policy. No authorization, file I/O or
   session handling belongs here. Keep the wire spellings `OS`, `sshHostKeys`
   and accept services with omitted descriptions.

5. **Overlay and peer relay**: preserve the wire names `RoutableIPs` and
   `PeerRelay`. Offer filtered overlay packets to an optional consumer with
   a weak return handle. Hand authenticated Disco allocation bodies to the
   device policy and encrypt its replies. All route admission, forwarding,
   sockets, grants, bindings, leases and listener state stay in netlab-core.

## Rebase procedure (new upstream release)

1. `git rebase v<new> netlab-hooks` (or cherry-pick the hook commits).
2. Resolve conflicts only inside the files listed by
   `git diff --stat v<old>..netlab-hooks`; anything else is upstream churn.
3. `cargo check -p slice-underlay -p ts_runtime -p ts_control -p ts_derp
   -p ts_netcheck -p ts_dataplane -p tailscale` and the fork crate tests.
4. Bump the rev pin in netlab-core, delete nothing there until CI is green.

6. **Control and flow hooks**. An instance may supply a guarded control
   stream, including the key fetch. A registered connection exposes only
   TXT writes. The embedding kernel owns DNS authorization, ACME and all
   certificate keys. A caller may bind a TCP source before connect and
   nominate a peer for an individual packet. Both directions require an
   approved default for that address family. More specific routes, blocks
   and inbound packet filters remain authoritative. Traffic observations
   count unpadded outbound and authenticated, accepted inbound IP bytes.

## DNS view

Keep opaque extra records and resolver bootstrap addresses through the existing
DNS callback. A bootstrap key identifies the normalized route (or defaults)
and the resolver's position after null entries are removed. The embedding
application owns record interpretation, upstream selection and transports.

## Per-device transport callbacks

The host may receive a weak overlay sender before inbound traffic, observe
built-in stack traffic for demultiplexing, project full DERP replacements,
and supply a preferred region. Optional resolver methods handle DERP TLS,
probe DNS and peer-only UDP. A host TLS profile requires its provider.
A tunnel association has no local port to advertise or map. Generation
changes invalidate host transports too. Configuration, region selection,
TLS profiles, socket routing, TUN and congestion policy live in the host.
