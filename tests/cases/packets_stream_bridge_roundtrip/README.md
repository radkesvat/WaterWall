# Packets stream bridge roundtrip

## Topology

- `tester-client`: `TesterClient` → `packets-to-stream`
- `packets-to-stream`: `PacketsToStream` → `stream-to-packets`
- `stream-to-packets`: `StreamToPackets` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.packet-mode=true`, `tester-client.packet-ipv4={"source-ip": "10.90.0.1", "dest-ip": "10.90.0.2", "transport": "tcp", "ttl": 64}`, `tester-server.packet-mode=true`, `tester-server.packet-ipv4={"source-ip": "10.90.0.1", "dest-ip": "10.90.0.2", "transport": "tcp", "ttl": 64}`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.packets_stream_bridge_roundtrip`

This case verifies that `PacketsToStream` and `StreamToPackets` preserve packet boundaries and payload integrity across their
  worker-packet-line to stream-line bridge.
