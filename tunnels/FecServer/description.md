# FecServer

## Overview

`FecServer` receives UDP datagrams protected by [FecClient](../FecClient/description.md).
It removes the forward error correction (FEC) framing, recovers missing
datagrams with Reed–Solomon parity and forwards the application data to a
UDP service. It protects the service's replies in the opposite direction.

The UDP service needs no FEC support. Both neighbors of `FecServer` must
preserve datagram boundaries.

## Typical placement

```text
Application host    UdpListener -> FecClient -> UdpConnector
Gateway             UdpListener -> FecServer -> UdpConnector
```

Only the path between the two FEC nodes carries repair packets.
`FecServer` decodes application requests and encodes replies. There is no FEC handshake.
FEC adds no encryption or peer authentication.

## Practical example

### Deliver datagrams to a UDP service

Run the destination UDP service on `127.0.0.1:20000` at the gateway, or
change the last connector to its real address and port. Save this as
`fec-server.json` and add it to the gateway's `core.json` under `configs`.
The [matching client](../FecClient/description.md#practical-example) sends FEC traffic
to the gateway on UDP port `19000`.

```json
{
  "name": "fec-server",
  "nodes": [
    {
      "name": "fec-in",
      "type": "UdpListener",
      "settings": {
        "address": "0.0.0.0",
        "port": 19000
      },
      "next": "fec-server"
    },
    {
      "name": "fec-server",
      "type": "FecServer",
      "settings": {
        "data-shards": 10,
        "parity-shards": 2,
        "flush-interval-ms": 20,
        "receive-timeout-ms": 1000,
        "send-mtu": 1500
      },
      "next": "to-service"
    },
    {
      "name": "to-service",
      "type": "UdpConnector",
      "settings": {
        "address": "127.0.0.1",
        "port": 20000
      }
    }
  ]
}
```

1. Start the service and the server. The example listens on all IPv4
   interfaces. Use a specific interface address if appropriate.
2. Start the client and send a datagram to its local UDP port `18080`.
3. Check that the service receives the original bytes on port `20000`.
   An echo service should produce one identical reply at the client. A normal
   UDP application can talk directly to the service on `20000`. Port `19000`
   expects FEC framing.

## Configuration

Set `type` to `"FecServer"`, give the node a unique `name` and set `next` to a
datagram-capable neighbor. Omit `settings` to use the defaults, or supply a
JSON object with any of the following fields. Use plain JSON integers.
Values such as `10.0`, `1e1` and `"10"` fail integer validation.

| Setting | Default | Valid values | Purpose |
| --- | --- | --- | --- |
| `data-shards` | `10` | `1..254` | Maximum original datagrams in one block. |
| `parity-shards` | `2` | `1..254` | Repair datagrams for a full block. The two shard counts must add up to at most `255`. |
| `flush-interval-ms` | `20` | `1..2147483647` | Time in milliseconds from the first datagram until the sender generates parity for a partial block of replies. |
| `receive-timeout-ms` | `1000` | `1..2147483647` | Time available to recover an incomplete block of incoming requests, in milliseconds. |
| `send-mtu` | Core `misc.mtu` (normally `1500`) | `60..65535` | Outgoing IPv4 packet budget in bytes, including UDP and FEC framing. |

**Match both shard counts on the two peers.** A receiver drops packets with
different counts. Each peer chooses its own timers and outgoing MTU. Keep
the receive timeout longer than the other peer's flush interval, allowing
extra time for network jitter and reordering.

## How recovery works

A shard is one data or repair packet. For example, with `data-shards` set
to `4` and `parity-shards` set to `2`, a full block contains six packets.

1. The sender forwards A, B, C and D as they arrive, then emits two repair packets.
2. If B and D go missing, the receiver delivers A and C immediately.
3. With A, C and both repair packets, it reconstructs B and D. If the original
   B arrives later, the receiver suppresses the duplicate.

Delivery can be out of order. When too few shards arrive, the pair has no
retransmission mechanism. It still delivers the originals it receives.

### Short bursts and bandwidth

The first datagram starts a timer. Later datagrams do not extend the
deadline. If the block fills first, parity goes out immediately. Otherwise
the sender rounds `actual data count × parity-shards / data-shards` up to
the next whole packet.

| Datagrams in a block with the default 10+2 settings | Repair packets |
| ---: | ---: |
| 1 | 1 |
| 3 | 1 |
| 6 | 2 |
| 10 | 2 |

A full block of equal-sized packets adds about 20% in parity plus framing.
An isolated packet costs a second packet when the timer fires. Repair packets
are sized for the largest datagram in the block, so mixed sizes can cost more.

If recovered replies arrive too late, shorten the server's
`flush-interval-ms`. To allow more time for late request shards to arrive,
increase the server's `receive-timeout-ms`. This can retain more data per line.

### Packet size and KCP

Allow 20 bytes for IPv4, 8 for UDP and 32 for standalone FEC. With
`send-mtu` set to `1500`, the maximum original datagram is **1440 bytes**.
Empty datagrams are supported. Oversized datagrams are dropped without
splitting. For a 1500-byte IPv6 path, set `send-mtu` to `1480` to leave space
for the larger IP header. Account for other encapsulation separately.

To protect KCP externally, place FEC on its datagram side.

```text
TcpListener -> KcpClient -> FecClient -> UdpConnector
UdpListener -> FecServer -> KcpServer -> TcpConnector
```

Set `"fec": false` on both [KcpClient](../KcpClient/description.md) and
[KcpServer](../KcpServer/description.md). For an IPv4 FEC budget of `1500`, set
`"send-mtu": 1468` on **both KCP nodes** to reserve the extra 32 bytes.
KCP's built-in FEC uses a different wire format. A standalone FEC node
requires its standalone peer.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Packets reach `19000` but the service sees nothing | Confirm that the sender is `FecClient`, both shard counts match and the last connector points to the service on `20000`. |
| Small replies work but large ones disappear | Check the service datagram size against the server's outgoing budget. Check the client's budget for large requests. |
| Recovery is intermittent | Keep all shards on one path. For weighted destinations, use `"balance-mode": "connection"` in [UdpConnector](../UdpConnector/description.md). |
| Loss grows after enabling FEC | Check that the link has room for the repair traffic. Reduce parity or the application rate if the link is saturated. |

## Line state and limits

The node borrows each UDP line and keeps separate send and receive state.
Use **one peer per line**. A new sender ID clears unfinished blocks from the
previous sender. The receiver ignores packets from the last eight retired IDs.

After receiving a request, `FecServer` includes the client ID in its replies.
If the client restarts, it discards late packets addressed to its old ID.
When the server accepts the new client ID, it discards queued output and
pending repair data from the previous client. If a service sends first, the
server has no client ID yet. Those early packets have ordinary best-effort
UDP delivery without this restart protection.

If the UDP line survives a client restart, a delayed service reply to an
old request can reach `FecServer` after it has accepted the new client ID.
The server then sends that reply with the **new** ID. If this matters to
your application, match replies to requests using IDs unique across restarts.

The receiver tracks duplicates across 64 recent blocks. It retains the
actual data for fewer blocks, depending on `misc.ram-profile` in `core.json`.
The limits below apply per line.

| RAM profile | Incomplete receive blocks | Retained shard data | Queued output bytes | Output buffer allocation charge |
| --- | ---: | ---: | ---: | ---: |
| `minimal`, `ultralow` or `0..2` | 4 | 2 MiB | 2 MiB | 8 MiB |
| `client`, `client-larger`, `server` or `3..6` | 8 | 8 MiB | 8 MiB | 32 MiB |

The sender keeps up to one partial block per line in addition to these
limits. Temporary memory for encoding and recovery grows with the shard
count and the largest datagram in the block.

A block can expire or be evicted under memory pressure. Repair stops for
that block. Within the 64-block window, a late original can still be
delivered once if its data was never delivered or reconstructed. The output
queue accounts for packet bytes, backing storage and saved routing information,
including copied names. Each original keeps its route. Repairs use the route
of the block's first original. Keep one peer per line. Recovery is best effort
when resources run short.

Finishing the line discards pending partial blocks and cancels outstanding
timers. The node disables splice for the chain because it needs the datagram
bytes to compute and apply parity.

## Node metadata

| Property | Value |
| --- | --- |
| Node flags | `kNodeFlagBlocksSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Datagram` |
| `layer_group_next_node` | `kNodeLayer4Datagram` |
| `required_padding_left` | `0` bytes |
