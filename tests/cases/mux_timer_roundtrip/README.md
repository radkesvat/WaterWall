# Mux timer roundtrip

## Topology

- `tester-client`: `TesterClient` → `mux-client`
- `mux-client`: `MuxClient` → `mux-server`
- `mux-server`: `MuxServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`mux-client.mode="timer"`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.mux_timer_roundtrip` uses Reactive Mux by default.
- `waterwall.mux_credit_timer_roundtrip` selects Credit Mux with `"flow-control": "credit"` on both endpoints in a [private copy](../../mux_credit_case.py).

This case verifies the same MUX pair in timer mode.
