# Bridge self pair rejected

## Topology

- `bridge-a`: `Bridge` paired with `bridge-a`

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.bridge_self_pair_rejected`

The runtime must exit with status `1` and include the diagnostic `Bridge: pair node "bridge-a" must name a distinct Bridge node`.
