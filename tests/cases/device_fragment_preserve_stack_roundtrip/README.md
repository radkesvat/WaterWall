# Device fragment preserve stack roundtrip

## Topology

- `tun`: `TunDevice` → `stack`
- `stack`: `PacketsToConnection` → `select-transport`
- `select-transport`: `Router` sends UDP to `out` and other traffic to `discard-other-transport`
- `discard-other-transport`: `BlackHole` (passive default)
- `out`: `UdpConnector` (terminal or independently bound endpoint)

## Settings

`tun.device-mtu=1500`.

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.device_fragment_preserve_stack_roundtrip`

Prerequisites: Linux network namespaces, root/CAP_NET_ADMIN and the devices/tools required by the probe; missing prerequisites remain visible skips.
