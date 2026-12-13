# Bridge nonreciprocal pair rejected

## Topology

- `bridge-a`: `Bridge` paired with `bridge-b`
- `bridge-b`: `Bridge` paired with `bridge-c`
- `bridge-c`: `Bridge` paired with `bridge-b`

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.bridge_nonreciprocal_pair_rejected`

The runtime must exit with status `1` and include the diagnostic `Bridge: pair configuration for node "bridge-a" is not reciprocal`.
