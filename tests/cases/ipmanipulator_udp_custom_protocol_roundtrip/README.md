# Ipmanipulator udp custom protocol roundtrip

## Topology

- `tester-client`: `TesterClient` → `udp-to-custom`
- `udp-to-custom`: `IpManipulator` → `custom-to-udp`
- `custom-to-udp`: `IpManipulator` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.packet-mode=true`, `tester-client.packet-ipv4={"source-ip": "10.84.0.1", "dest-ip": "10.84.0.2", "transport": "udp", "ttl": 64, "worker-affine-flow": true}`, `tester-server.packet-mode=true`, `tester-server.packet-ipv4={"source-ip": "10.84.0.1", "dest-ip": "10.84.0.2", "transport": "udp", "ttl": 64, "worker-affine-flow": true}`. Worker-affine source ports keep four distinct transport flows on their expected workers after decoding, while retaining six verified chunks per worker.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.ipmanipulator_udp_custom_protocol_roundtrip`

This case verifies the equivalent custom protocol-number mapping for UDP.
