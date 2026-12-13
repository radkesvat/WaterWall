# Disturber passthrough

## Topology

- `tester-client`: `TesterClient` → `disturber`
- `disturber`: `Disturber` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.disturber_passthrough`

This case verifies that `Disturber` with default zero-probability settings behaves like a transparent middle tunnel.
