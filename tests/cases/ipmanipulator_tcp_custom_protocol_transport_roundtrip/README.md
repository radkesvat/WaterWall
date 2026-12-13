# Ipmanipulator tcp custom protocol transport roundtrip

## Topology

- `tester-client`: `TesterClient` → `tcp-to-custom`
- `tcp-to-custom`: `IpManipulator` → `custom-to-tcp`
- `custom-to-tcp`: `IpManipulator` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.packet-mode=true`, `tester-client.packet-ipv4={"source-ip": "10.85.0.1", "dest-ip": "10.85.0.2", "transport": "tcp", "ttl": 64, "worker-affine-flow": true}`, `tester-server.packet-mode=true`, `tester-server.packet-ipv4={"source-ip": "10.85.0.1", "dest-ip": "10.85.0.2", "transport": "tcp", "ttl": 64, "worker-affine-flow": true}`. Worker-affine source ports keep four distinct transport flows on their expected workers after decoding, while retaining six verified chunks per worker.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.ipmanipulator_tcp_custom_protocol_transport_roundtrip`

This case verifies two chained upstream `IpManipulator` nodes wrap TCP in a custom protocol and then explicitly unwrap it back
  to valid TCP before `TesterServer` sees it.
