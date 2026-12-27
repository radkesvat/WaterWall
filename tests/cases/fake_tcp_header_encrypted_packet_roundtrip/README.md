# Encrypted FakeTcpHeader packets

## Topology

`TesterClient → FakeTcpHeaderClient → FakeTcpHeaderServer → TesterServer`

## Settings

Matching fixture passwords insert both private packet encryption helpers.
The tester verifies complete UDP packets in both directions. The largest
1,439-byte native packet reaches the 1,500-byte carrier limit with no TCP
options. This exercises placement of both helpers in the same chain without
a raw socket or a network device.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.fake_tcp_header_encrypted_packet_roundtrip`
