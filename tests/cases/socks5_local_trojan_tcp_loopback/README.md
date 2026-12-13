# Local SOCKS5 stream with an inner proxy

`TesterClient` sends an inner proxy request through `Socks5Client` across a
loopback TCP hop. `Socks5Server` hands the stream to the local inner server.
The SOCKS request names `local.test:24938`. The inner request supplies
`127.0.0.1:24937`, where the destination listener reaches `TesterServer`.
All variants require a successful [Tester roundtrip](../../README.md#runner-verdicts).

| Selection | Inner pair |
| --- | --- |
| `waterwall.socks5_local_trojan_tcp_loopback` | Trojan using this [configuration](config.json) |
| `waterwall.socks5_local_vless_tcp_loopback` | VLESS using a UUID |
| `waterwall.socks5_local_vmess_tcp_loopback` | VMess using a UUID and eight chunks per tester to fit its pre-authentication input limit |

The [variant driver](../../socks5_local_stream_integration.py) derives the
VLESS and VMess cases from the same configuration in a private directory.
