# Bridge nonbridge pair rejected

## Topology

- `bridge-a`: `Bridge` paired with `dropper`
- `dropper`: `BlackHole` (terminal or independently bound endpoint)

## Settings

`dropper.mode="passive"`.

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.bridge_nonbridge_pair_rejected`

The runtime must exit with status `1` and include the diagnostic `Bridge: pair node "dropper" must name a distinct Bridge node`.
