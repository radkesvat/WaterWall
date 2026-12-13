# HTTP CONNECT before the inner Trojan handshake

`waterwall.http_proxy_connect_trojan` runs
`TcpListener → HttpProxyServer → TrojanServer → TcpConnector` on loopback.
The [probe](probe.py) waits for HTTP 200 before sending any Trojan bytes.
Waiting for the inner handshake to acknowledge CONNECT would stall both sides.

The CONNECT request names port 9. The subsequent Trojan request names the
probe's ephemeral origin port. The origin must receive exactly the client
payload and the client must receive the origin reply before the deadline.
