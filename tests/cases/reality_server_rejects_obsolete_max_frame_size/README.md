# Reality server rejects obsolete max frame size

## Topology

- `tester-client`: `TesterClient` → `reality-server`
- `reality-server`: `RealityServer` → `black-hole`
- `black-hole`: `BlackHole` (terminal or independently bound endpoint)
- `visitor-black-hole`: `BlackHole` (terminal or independently bound endpoint)

## Settings

`black-hole.mode="passive"`, `visitor-black-hole.mode="passive"`.

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.reality_server_rejects_obsolete_max_frame_size`

The runtime must exit with status `1` and include the diagnostic `RealityServer: 'max-frame-size' is obsolete`.

Contract exercised: Negative startup cases proving Reality v2 rejects the obsolete `max-frame-size` key instead of silently ignoring it.
