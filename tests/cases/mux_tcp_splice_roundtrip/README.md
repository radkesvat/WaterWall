# Mux tcp splice roundtrip

## Topology

- `speedtest-client`: `TesterClient` → `client-to-mux-client`
- `client-to-mux-client`: `TcpConnector` (terminal or independently bound endpoint)
- `mux-client-listener`: `TcpListener` → `mux-client`
- `mux-client`: `MuxClient` → `mux-client-to-mux-server`
- `mux-client-to-mux-server`: `TcpConnector` (terminal or independently bound endpoint)
- `mux-server-listener`: `TcpListener` → `mux-server`
- `mux-server`: `MuxServer` → `mux-server-to-speedtest-server`
- `mux-server-to-speedtest-server`: `TcpConnector` (terminal or independently bound endpoint)
- `speedtest-server-listener`: `TcpListener` → `speedtest-server`
- `speedtest-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`speedtest-client.allow-early-response=true`, `mux-client.mode="fixed-connections-count"`, `mux-client.per-worker-connections-count=1`, `mux-client.child-buffer-limit=67108864`, `mux-server.child-buffer-limit=67108864`, `speedtest-server.streaming-response=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.mux_tcp_splice_roundtrip` uses Reactive Mux with WATERWALL_TEST_SPLICE=true.
- `waterwall.mux_tcp_no_splice_roundtrip` uses Reactive Mux with WATERWALL_TEST_SPLICE=false.
- `waterwall.mux_credit_tcp_splice_roundtrip` and `waterwall.mux_credit_tcp_no_splice_roundtrip` select Credit Mux with `"flow-control": "credit"` in [private copies](../../mux_credit_case.py) with splice enabled and disabled respectively.
