# Softiplimiter identification failure close probe

## Topology

- `proxy-listener`: `TcpListener` → `soft-limiter`
- `soft-limiter`: `SoftIpLimiter` → `blackhole`
- `blackhole`: `BlackHole` (terminal or independently bound endpoint)

## Settings

`blackhole.mode="passive"`.

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.softiplimiter_identification_failure_close_probe`
