# Device fragment policy invalid

## Topology

- `tun`: `TunDevice` → `stack`
- `stack`: `PacketsToConnection` → `out`
- `out`: `UdpConnector` (terminal or independently bound endpoint)

## Settings

`tun.device-mtu=1500`.

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.device_fragment_policy_invalid`

The runtime must exit with status `1` and include the diagnostic `Device source fragment-policy must be reassemble or preserve-fragments`.
