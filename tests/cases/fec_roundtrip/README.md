# Standalone FEC roundtrip

`waterwall.fec_roundtrip` uses the [probe runner](../../README.md#runner-verdicts)
with one worker in a private loopback namespace. The Python probe owns the
application, the UDP relay between the chains, and the service.

```text
app → UdpListener → FecClient → UdpConnector → relay
relay → UdpListener → FecServer → UdpConnector → service
```

The relay captures four data packets and two parity packets. It withholds two
originals and forwards the remainder with duplicates and reordering. The
service must receive the four original datagrams exactly once, including an
empty datagram and a 1440-byte payload that fills the IPv4 MTU budget.
Every client shard must carry a zero `reply_to`. Every server shard must
echo the client's sender ID in that field, including the timed parity packet.

The service sends just one reply. The relay waits for its timed parity packet
and delivers only that packet until the application confirms recovery. The
500 ms flush interval gives the first four writes room to form one full block.
A late original or repeated parity must produce no extra delivery. This probe
checks payloads and endpoint continuity, leaving exact timer boundaries to
the native tests.
