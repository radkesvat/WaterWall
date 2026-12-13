# Http upgrade custom bidirectional tcp loopback

## Topology

- `tester-client`: `TesterClient` → `http-client`
- `http-client`: `HttpClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `http-server`
- `http-server`: `HttpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.allow-early-response=true`, `tester-server.streaming-response=true`.

The client preserves all eleven verification chunks (3,216,936 bytes) but sends
at most 16 KiB per dispatch, yielding for 1 ms between deliveries. This lets the
socket handshake progress while keeping the successful roundtrip within HTTP's
2 MiB byte / 8 MiB charge waiting budget. Sending the entire request before the
peer can respond is an overload case; focused HTTP unit tests verify its refusal.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.http_upgrade_custom_bidirectional_tcp_loopback`

This case verifies the same custom-upgrade raw bidirectional transport across a real TCP loopback transport.
