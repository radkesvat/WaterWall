# Packets stream bridge tcp multiworker roundtrip

## Topology

- `tester-client`: `TesterClient` → `packets-to-stream`
- `packets-to-stream`: `PacketsToStream` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `stream-to-packets`
- `stream-to-packets`: `StreamToPackets` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.packet-mode=true`, `tester-client.packet-ipv4={"source-ip": "10.92.0.1", "dest-ip": "10.92.0.2", "transport": "tcp", "ttl": 64, "worker-affine-flow": true}`, `tester-server.packet-mode=true`, `tester-server.packet-ipv4={"source-ip": "10.92.0.1", "dest-ip": "10.92.0.2", "transport": "tcp", "ttl": 64, "worker-affine-flow": true}`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.packets_stream_bridge_tcp_multiworker_roundtrip`
