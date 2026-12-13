# Udp over tcp roundtrip

## Topology

- `tester-client`: `TesterClient` → `uot-client`
- `uot-client`: `UdpOverTcpClient` → `uot-server`
- `uot-server`: `UdpOverTcpServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.udp_over_tcp_roundtrip`

This case verifies that `UdpOverTcpClient` and `UdpOverTcpServer` preserve UDP datagram contents through their
  length-prefixed framing.
