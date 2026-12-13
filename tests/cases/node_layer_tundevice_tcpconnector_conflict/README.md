# Node layer tundevice tcpconnector conflict

## Topology

- `tun-in`: `TunDevice` → `tcp-out`
- `tcp-out`: `TcpConnector` (terminal or independently bound endpoint)

## Settings

`tun-in.device-mtu=1400`.

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.node_layer_tundevice_tcpconnector_conflict`

The runtime must exit with status `1` and include the diagnostic `requires same layer on both sides, but sides resolved to incompatible domains`.
