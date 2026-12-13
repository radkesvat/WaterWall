# Packets stream bridge hard validation roundtrip

## Topology

- `tester-client`: `TesterClient` → `packets-to-stream`
- `packets-to-stream`: `PacketsToStream` → `stream-to-packets`
- `stream-to-packets`: `StreamToPackets` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.packet-mode=true`, `tester-client.packet-ipv4={"source-ip": "10.94.0.1", "dest-ip": "10.94.0.2", "transport": "tcp", "ttl": 64}`, `tester-server.packet-mode=true`, `tester-server.packet-ipv4={"source-ip": "10.94.0.1", "dest-ip": "10.94.0.2", "transport": "tcp", "ttl": 64}`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.packets_stream_bridge_hard_validation_roundtrip`

This case verifies that `PacketsToStream` and `StreamToPackets` accept valid IPv4/TCP packets when `packet-validation-level` is
  set to `hard` on both sides of the bridge.
