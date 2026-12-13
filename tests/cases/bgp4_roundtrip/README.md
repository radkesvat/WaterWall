# Bgp4 roundtrip

## Topology

- `tester-client`: `TesterClient` → `bgp4-client`
- `bgp4-client`: `Bgp4Client` → `bgp4-server`
- `bgp4-server`: `Bgp4Server` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `tester-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.bgp4_roundtrip`

This case verifies that `Bgp4Client` and `Bgp4Server` preserve bidirectional stream payloads through BGP-like frames, including
  the first upstream OPEN frame and subsequent non-OPEN frames.
