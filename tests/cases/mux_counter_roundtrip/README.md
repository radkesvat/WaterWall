# Mux counter roundtrip

## Topology

- `tester-client`: `TesterClient` → `mux-client`
- `mux-client`: `MuxClient` → `mux-server`
- `mux-server`: `MuxServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`mux-client.mode="counter"`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.mux_counter_roundtrip` uses Reactive Mux by default.
- `waterwall.mux_credit_counter_roundtrip` selects Credit Mux with `"flow-control": "credit"` on both endpoints in a [private copy](../../mux_credit_case.py).

This case verifies basic `MuxClient` and `MuxServer` framing in counter mode.
