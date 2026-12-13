# Muxserver admission idle probe

## Topology

- `mux-listener`: `TcpListener` → `mux-server`
- `mux-server`: `MuxServer` → `parking-router`
- `parking-router`: `Router` → `unused-connector`
- `unused-connector`: `TcpConnector` (terminal or independently bound endpoint)

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.muxserver_admission_idle_probe` uses Reactive Mux by default.
- [`waterwall.mux_credit_wire_probe`](../mux_credit_wire_probe/) checks Credit Mux admission and idle policies across two negotiated parents.
