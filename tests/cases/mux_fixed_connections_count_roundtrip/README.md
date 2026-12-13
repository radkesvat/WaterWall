# Mux fixed connections count roundtrip

## Topology

- `tester-client`: `TesterClient` → `connection-fisher-client`
- `connection-fisher-client`: `ConnectionFisherClient` → `mux-client`
- `mux-client`: `MuxClient` → `mux-server`
- `mux-server`: `MuxServer` → `connection-fisher-server`
- `connection-fisher-server`: `ConnectionFisherServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`mux-client.mode="fixed-connections-count"`, `mux-client.per-worker-connections-count=2`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.mux_fixed_connections_count_roundtrip` uses Reactive Mux by default.
- `waterwall.mux_credit_fixed_connections_count_roundtrip` selects Credit Mux with `"flow-control": "credit"` on both endpoints in a [private copy](../../mux_credit_case.py).

This case verifies the same MUX pair in fixed connection count mode with two parent mux connections per worker while
  `ConnectionFisherClient` creates multiple child lines per worker.
