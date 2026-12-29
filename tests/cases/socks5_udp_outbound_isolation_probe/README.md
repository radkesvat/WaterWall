# SOCKS UDP outbound isolation

Run `waterwall.socks5_udp_outbound_isolation_probe` with the
[CTest probe runner](../../README.md#runner-verdicts) in a private loopback namespace.

The [probe](probe.py) opens four simultaneous associations through
`TcpUdpListener → Socks5Server → UdpConnector`. One worker keeps all the
outbound lines on the same worker. Four distinct source endpoints must be
visible at the backends, including when the same physical endpoint is requested
by IP and by the name `localhost`.

Replies arrive in reverse order. Each client must see its own relay as the
sender and the original SOCKS address, port and payload in the datagram.
Packets to A from a backend used only by B and from a third, unused backend
must never reach either client.
