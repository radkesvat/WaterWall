# Halfduplex roundtrip

## Topology

- `tester-client`: `TesterClient` → `halfduplex-client`
- `halfduplex-client`: `HalfDuplexClient` → `halfduplex-server`
- `halfduplex-server`: `HalfDuplexServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.halfduplex_roundtrip`

This case verifies that `HalfDuplexClient` and `HalfDuplexServer` split and reconstruct one logical line correctly.
