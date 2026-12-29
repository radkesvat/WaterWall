# SOCKS UDP packet balancing

Run `waterwall.socks5_udp_packet_balancing_probe` with the
[CTest probe runner](../../README.md#runner-verdicts) in a private loopback namespace.

The [probe](probe.py) sends datagrams from two associations through
`TcpUdpListener → Socks5Server → UdpConnector` on one worker. The connector
has two IPv4 loopback backends with weights 3 and 1. Its configured targets
override the logical domain, IPv4 and IPv6 destinations. DNS is disabled.

The first unused backend cannot send a reply. All requests for one logical
destination on one association must use the same source endpoint. Distinct
flows have different endpoints, including two clients asking for the same
mixed-case domain. The backends hold all replies and return them in reverse
order. The complete SOCKS header must match each request, including for
empty datagrams. Either backend can win any draw, including every draw.
