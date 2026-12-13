# Ping server packets to connection alignment roundtrip

## Topology

- `tester-client`: `TesterClient` → `socks5-client`
- `socks5-client`: `Socks5Client` → `proxy-connector`
- `proxy-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `proxy-listener`: `TcpListener` → `socks5-server`
- `socks5-server`: `Socks5Server` → `connection-to-packets`
- `connection-to-packets`: `ConnectionToPackets` → `ping-client`
- `ping-client`: `PingClient` → `ping-server`
- `ping-server`: `PingServer` → `packets-to-connection`
- `packets-to-connection`: `PacketsToConnection` → `select-transport`
- `select-transport`: `Router` sends TCP to `target-connector` and other traffic to `discard-other-transport`
- `discard-other-transport`: `BlackHole` (passive default)
- `target-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `target-listener`: `TcpListener` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`connection-to-packets.mtu=1400`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.ping_server_packets_to_connection_alignment_roundtrip`

The scenario carries a TCP roundtrip through PingServer and
PacketsToConnection. The two Ping nodes send different ICMP type and code
pairs. The decoder recovers the IPv4 header, the TCP header and its payload
from the reused IPv4 carrier header and the bytes after the ICMP prefix.
