# SOCKS UDP late reply

Run `waterwall.socks5_udp_late_reply_probe` with the
[CTest probe runner](../../README.md#runner-verdicts) in a private loopback namespace.

The [probe](probe.py) opens three associations on one worker through
`TcpUdpListener → Socks5Server → UdpConnector`. A and C contact the same
backend while B contacts a second backend. All three are live together
before A's control connection closes. This guarantees distinct outbound
ports without making assumptions about port reuse after close.

The probe waits until A's outbound port is available, then sends a delayed
reply to that port. No client may receive it. B and C must still receive
their own replies with their original SOCKS headers and relay endpoints.
