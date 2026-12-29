# Udp connector packet balance mode roundtrip

## Topology

- `tester-client`: `TesterClient` → `packets-to-stream`
- `packets-to-stream`: `PacketsToStream` → `udp-connector`
- `udp-connector`: `UdpConnector` (terminal or independently bound endpoint)
- `udp-listener-25950`: `UdpListener` → `stream-to-packets-25950`
- `stream-to-packets-25950`: `StreamToPackets` → `tester-server-25950`
- `tester-server-25950`: `TesterServer` (terminal or independently bound endpoint)
- `udp-listener-25951`: `UdpListener` → `stream-to-packets-25951`
- `stream-to-packets-25951`: `StreamToPackets` → `tester-server-25951`
- `tester-server-25951`: `TesterServer` (terminal or independently bound endpoint)
- `udp-listener-25952`: `UdpListener` → `stream-to-packets-25952`
- `stream-to-packets-25952`: `StreamToPackets` → `tester-server-25952`
- `tester-server-25952`: `TesterServer` (terminal or independently bound endpoint)
- `udp-listener-25953`: `UdpListener` → `stream-to-packets-25953`
- `stream-to-packets-25953`: `StreamToPackets` → `tester-server-25953`
- `tester-server-25953`: `TesterServer` (terminal or independently bound endpoint)

## Settings

`tester-client.packet-mode=true`, `tester-client.packet-ipv4={"source-ip": "10.92.0.1", "dest-ip": "10.92.0.2", "transport": "udp", "ttl": 64}`, `udp-connector.balance-mode="packet"`, `tester-server-25950.packet-mode=true`, `tester-server-25950.packet-ipv4={"source-ip": "10.92.0.1", "dest-ip": "10.92.0.2", "transport": "udp", "ttl": 64}`, `tester-server-25951.packet-mode=true`, `tester-server-25951.packet-ipv4={"source-ip": "10.92.0.1", "dest-ip": "10.92.0.2", "transport": "udp", "ttl": 64}`, `tester-server-25952.packet-mode=true`, `tester-server-25952.packet-ipv4={"source-ip": "10.92.0.1", "dest-ip": "10.92.0.2", "transport": "udp", "ttl": 64}`, `tester-server-25953.packet-mode=true`, `tester-server-25953.packet-ipv4={"source-ip": "10.92.0.1", "dest-ip": "10.92.0.2", "transport": "udp", "ttl": 64}`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.udp_connector_packet_balance_mode_roundtrip`

This case verifies that `UdpConnector` accepts `balance-mode: "packet"` with multiple weighted `localhost` domain targets,
  resolves those targets through the local domain-resolution path, and preserves packet integrity while balancing packets across several UDP loopback
  listener ports. The client sends all eleven requests with a 20 ms delay
  between packets. Two consecutive selections of the same listener can
  otherwise reach it while the previous packet is still being published.
