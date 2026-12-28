# Embedded gVisor netstack

This directory contains the gVisor netstack dependency closure used by IMS.
It is derived from [gVisor commit `e0cb0095337340f333b83fb2d81880456d4f65dc`](https://github.com/gvisor/gvisor/commit/e0cb0095337340f333b83fb2d81880456d4f65dc).

Selected changes from [upstream through `75fbf8e`](https://github.com/google/gvisor/compare/e0cb0095337340f333b83fb2d81880456d4f65dc...75fbf8ead96c69c70d3c960fff48158868ee977f)
are backported on top of that baseline.

- Address, prefix and transport endpoint migration to `net/netip`
  ([`1c5e804`](https://github.com/google/gvisor/commit/1c5e804fd9196ade0ceffe6c073a39d6fc5c9889))
  and [`gonet` cleanup](https://github.com/google/gvisor/commit/a56fcfff145ef368087ceac59a8b216b18b75271).
  The subset omits upstream's deprecated address aliases and constructors.
  Use `netip.Addr`, `netip.Prefix` and `netip.AddrPort` directly. Assigned
  prefixes retain host bits. Route destinations are masked on insertion.
- IPv6 extension header lengths (`b2694e2`) and ephemeral port selection
  (`b0a3b9e`, `e00ad46`).
- TCP control segment queue limits and small receive segment coalescing
  (`44cb4f5`, `3f3b3d7`).
- TCP RACK recovery and reordering window (`3a7cef1`, `e0e7737`, `d6f202f`),
  MSS splitting (`d062157`), timer wakeups (`6b168cb`), and TIME_WAIT reuse
  (`8347a3d`).

Only the userspace IPv4/IPv6, TCP, UDP, channel link endpoint, static address
and route handling, fragmentation, ICMP echo, inbound ICMP error/PMTU handling,
and their supporting packages are retained.
IMS keeps IKE, ESP policy, replay protection, and the outer data planes outside
this directory.

This is intentionally not a general-purpose netstack. It does not include
iptables/nftables, NAT, conntrack, ICMP sockets, raw sockets, packet sockets,
ARP, NDP, IGMP/MLD, multicast membership, bridge support, dynamic address
discovery, or checkpoint/restore. The IMS integration supplies negotiated
inner addresses and direct routes.

The source keeps the upstream copyright headers and complete gVisor license
text, including the Apache 2.0, MIT-style, and BSD notices used by copied files.
Generated Go and assembly files required by the standard Go toolchain are
checked in so application builds do not require Bazel.

The embedded subset is compiled in CI-compatible mode for Linux, macOS, and
Windows on both amd64 and arm64. Updating the upstream commit requires copying
the same dependency closure again and rerunning that six-target build matrix.
