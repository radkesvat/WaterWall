# Softiplimiter vless reject distinct ip probe

## Topology

- `proxy-listener`: `TcpListener` → `soft-limiter`
- `soft-limiter`: `SoftIpLimiter` → `vless-server`
- `vless-server`: `VlessServer` → `blackhole`
- `blackhole`: `BlackHole` (terminal or independently bound endpoint)

## Settings

`blackhole.mode="passive"`.

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.softiplimiter_vless_reject_distinct_ip_probe`
