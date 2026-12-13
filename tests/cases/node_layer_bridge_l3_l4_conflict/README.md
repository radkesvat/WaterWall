# Node layer bridge l3 l4 conflict

## Topology

- `tun-in`: `TunDevice` → `bridge-a`
- `bridge-a`: `Bridge` paired with `bridge-b`
- `tcp-in`: `TcpListener` → `bridge-b`
- `bridge-b`: `Bridge` paired with `bridge-a`

## Settings

`tun-in.device-mtu=1400`.

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.node_layer_bridge_l3_l4_conflict`

The runtime must exit with status `1` and include the diagnostic `registered layer relation between node`.
