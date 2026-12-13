# Ping direct real adapters roundtrip

## Topology

- `raw-in-out`: `RawSocket` → `carrier-addresses`
- `carrier-addresses`: `IpOverrider` → `ping-server`
- `ping-server`: `PingServer` → `server-tun`
- `server-tun`: `TunDevice` (terminal or independently bound endpoint)

The fixture sets `server-tun.device-mtu` to 1,490. IpOverrider translates
incoming wire addresses to the native pair and outgoing carrier addresses back
to the wire pair.

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.ping_direct_real_adapters_roundtrip`

Prerequisites: Linux network namespaces, root/CAP_NET_ADMIN and the devices/tools required by the probe; missing prerequisites remain visible skips.

The probe injects a type 253/code 17 carrier through RawSocket, IpOverrider
and PingServer into TunDevice. The kernel's native Echo Reply returns as an
independent type 254/code 66 carrier. The probe checks the carrier addresses,
both visible checksums, the exact native Echo Reply bytes and the final
saved-protocol and sender-role bytes. It also verifies the 1,500-byte carrier
boundary and rejection of a reflected server-role frame. Linux capture can
discard the 1,501-byte datagram before it reaches PingServer. The
[Ping wire unit](../../unittests/tunnels/ping/ping_wire_test.c) checks the
decoder's own size limit directly.
