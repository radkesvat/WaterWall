# Reality client rejects obsolete max frame size

## Topology

- `tester-client`: `TesterClient` → `reality-client`
- `reality-client`: `RealityClient` → `black-hole`
- `black-hole`: `BlackHole` (terminal or independently bound endpoint)

## Settings

`reality-client.sni="tls.integration.test"`, `black-hole.mode="passive"`.

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.reality_client_rejects_obsolete_max_frame_size`

The runtime must exit with status `1` and include the diagnostic `RealityClient: 'max-frame-size' is obsolete`.

Contract exercised: Negative startup cases proving Reality v2 rejects the obsolete `max-frame-size` key instead of silently ignoring it.
