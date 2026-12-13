# Ping new ip icmp roundtrip

## Topology

- `tester-client`: `TesterClient` → `ping-client`
- `ping-client`: `PingClient` → `ping-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)
- `ping-server`: `PingServer` → `tester-server`

## Settings

`tester-client.packet-mode=true`, `tester-client.packet-ipv4={"source-ip": "10.80.0.1", "dest-ip": "10.80.0.2", "protocol": 253, "ttl": 64}`, `tester-server.packet-mode=true`, `tester-server.packet-ipv4={"source-ip": "10.80.0.1", "dest-ip": "10.80.0.2", "protocol": 253, "ttl": 64}`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.ping_new_ip_icmp_roundtrip`

The direct packet chain carries complete native IPv4 packets in both
directions. The client sends ICMP type 253/code 7 and the server sends
type 254/code 12. Each endpoint recovers the native payload and protocol
from the carrier and preserves the original IPv4 addresses.
