# Device fragment normalized sink

## Topology

- `tun`: `TunDevice` → `rewrite`
- `rewrite`: `IpOverrider` → `xor`
- `xor`: `ObfuscatorClient` → `stack`
- `stack`: `BlackHole` (terminal or independently bound endpoint)

## Settings

`tun.device-mtu=1500`, `stack.mode="passive"`.

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.device_fragment_normalized_sink`

Prerequisites: Linux network namespaces, root/CAP_NET_ADMIN and the devices/tools required by the probe; missing prerequisites remain visible skips.
