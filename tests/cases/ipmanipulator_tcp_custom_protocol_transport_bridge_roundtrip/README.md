# Ipmanipulator tcp custom protocol transport bridge roundtrip

## Topology

- `tester-client`: `TesterClient` → `tcp-to-custom`
- `tcp-to-custom`: `IpManipulator` → `client-bridge`
- `client-bridge`: `Bridge` paired with `server-bridge`
- `tester-server`: `TesterServer` → `custom-to-tcp`
- `custom-to-tcp`: `IpManipulator` → `server-bridge`
- `server-bridge`: `Bridge` paired with `client-bridge`

## Settings

`tester-client.packet-mode=true`, `tester-client.packet-ipv4={"source-ip": "10.86.0.1", "dest-ip": "10.86.0.2", "transport": "tcp", "ttl": 64, "worker-affine-flow": true}`, `tester-server.packet-mode=true`, `tester-server.packet-ipv4={"source-ip": "10.86.0.1", "dest-ip": "10.86.0.2", "transport": "tcp", "ttl": 64, "worker-affine-flow": true}`. Worker-affine source ports keep four distinct transport flows on their expected workers after decoding, while retaining six verified chunks per worker.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.ipmanipulator_tcp_custom_protocol_transport_bridge_roundtrip`

This case verifies a TCP packet mapped to a custom protocol crosses a `Bridge`, then is restored downstream to valid TCP before
  `TesterServer` sees it.
