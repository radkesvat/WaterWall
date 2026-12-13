# WireGuard packet roundtrip

Exercises real handshakes and bidirectional inner packets over loopback:
`TesterClient -> WireGuardClient -> UdpConnector`,
`UdpListener -> WireGuardServer(mode=packet) -> TesterServer`.
The server binds to `0.0.0.0` and the client addresses it at `127.0.0.2`. The
handshake and data replies must come from that address to reach the client carrier.
The server learns the authenticated client endpoint. The client carrier has no
fabricated source metadata. Run through the registered namespace test harness.

## Startup controls

`waterwall.wireguard_udpconnector_packet_roundtrip` uses two disjoint server
peer ranges. The [configuration probe](../../wireguard_server_config_test.py)
copies the server settings and worker count from this case, then changes one
server field. It uses `TesterClient → WireGuardServer → BlackHole` so builds
without WireGuardClient can still check construction. Each variant requires
the WireGuardServer diagnostic and exit 1 before worker startup.

| Selection | Change |
| --- | --- |
| `waterwall.wireguard_server_missing_mode` | Remove `mode`. |
| `waterwall.wireguard_server_bad_mode` | Set `mode` to `unknown`. |
| `waterwall.wireguard_packet_overlapping_ranges` | Change the second peer's `allowedips` to `10.44.0.0/24`, which includes the first peer's `10.44.0.1/32`. |
