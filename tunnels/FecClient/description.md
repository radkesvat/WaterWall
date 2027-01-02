# FecClient

## Overview

`FecClient` adds forward error correction (FEC) to a UDP path. It groups
requests into blocks and sends the originals plus Reed–Solomon repair packets
to [FecServer](../FecServer/description.md). On the return path it removes the FEC framing
and recovers missing replies when enough packets arrive in time.

Use this pair when an application can use a late datagram but cannot wait for
a retransmission. Both neighbors must preserve datagram boundaries.

## Typical placement

```text
Application host    UdpListener -> FecClient -> UdpConnector
Gateway             UdpListener -> FecServer -> UdpConnector
```

Only the path between the two FEC nodes carries repair packets.
`FecClient` encodes application requests and decodes replies. There is no FEC handshake.
FEC adds no encryption or peer authentication.

## Practical example

### Relay a local UDP application

Save this as `fec-client.json` on the application host and add it to the
`configs` array in `core.json`. Replace `198.51.100.10` with the gateway's
address. The [matching server](../FecServer/description.md#practical-example) listens on
UDP port `19000` and forwards the original datagrams to a service on its
own `127.0.0.1:20000`.

```json
{
  "name": "fec-client",
  "nodes": [
    {
      "name": "app-in",
      "type": "UdpListener",
      "settings": {
        "address": "127.0.0.1",
        "port": 18080
      },
      "next": "fec-client"
    },
    {
      "name": "fec-client",
      "type": "FecClient",
      "settings": {
        "data-shards": 10,
        "parity-shards": 2,
        "flush-interval-ms": 20,
        "receive-timeout-ms": 1000,
        "send-mtu": 1500
      },
      "next": "to-gateway"
    },
    {
      "name": "to-gateway",
      "type": "UdpConnector",
      "settings": {
        "address": "198.51.100.10",
        "port": 19000
      }
    }
  ]
}
```

1. Start the UDP service and the gateway, then start the client.
2. Point the application at UDP `127.0.0.1:18080` on the client host.
3. For a round-trip check, use a UDP echo service at the gateway's destination.
   Send a short message and check that the application gets one identical reply.
   For a single-host test, use `127.0.0.1` as the client's gateway address too.

## Configuration

Set `type` to `"FecClient"`, give the node a unique `name` and set `next` to a
datagram-capable neighbor. **Both FEC nodes accept these settings.** Omit
`settings` to use the defaults, or supply a JSON object with plain integers.
Values such as `10.0`, `1e1` and `"10"` fail integer validation.

| Setting | Default | Valid values | Purpose |
| --- | --- | --- | --- |
| `data-shards` | `10` | `1..254` | Maximum original datagrams in one block. |
| `parity-shards` | `2` | `1..254` | Repair datagrams for a full block. The two shard counts must add up to at most `255`. |
| `flush-interval-ms` | `20` | `1..2147483647` | Deadline in milliseconds from the first outgoing datagram to generate repairs for a partial block. |
| `receive-timeout-ms` | `1000` | `1..2147483647` | Time in milliseconds from the first received shard to recover that block. Later arrivals do not extend it. |
| `send-mtu` | Core `misc.mtu` (normally `1500`) | `60..65535` | Outgoing IPv4 packet budget in bytes, including UDP and FEC framing. |

**Match both shard counts on the two peers.** A receiver drops packets with
different counts. Each peer chooses its own timers and outgoing MTU.

| Traffic | Sender controls `flush-interval-ms` and `send-mtu` | Receiver controls `receive-timeout-ms` |
| --- | --- | --- |
| Requests | FecClient | FecServer |
| Replies | FecServer | FecClient |

Keep the receive timeout longer than the other peer's flush interval.
Allow extra time for network jitter and reordering. The receiver can also
[run out of space](#line-state-and-limits) before the timeout.

## How recovery works

A shard is one original or repair packet. The sender queues each original
as it arrives without waiting for a full block. When an original fills a
block, the sender also computes the repairs before it starts handing off
that batch. A busy neighbor can delay transmission.

For example, with `data-shards` set to `4` and `parity-shards` set to `2`,
a full block contains six packets.

1. The client sends A, B, C and D followed by two repair packets.
2. B and D go missing. The server forwards A and C without waiting for B.
3. Both repair packets arrive in time. The server reconstructs B and D.
   The service can see A, C, B, D in that order.

There are no retransmissions. The receiver marks each original as seen
when it receives or reconstructs it, **before** trying to queue it for
the application. If that queue is full, the receiver drops the datagram.
It still suppresses a late copy of the same original.

### Short bursts and bandwidth

The first datagram starts the flush timer. Later datagrams do not extend
the deadline. The sender generates repairs when the block fills or the
deadline arrives, whichever happens first. For a partial block, round
`actual data count × parity-shards / data-shards` up to the next whole packet.

| Datagrams in a block with the default 10+2 settings | Repair packets |
| ---: | ---: |
| 1 | 1 |
| 3 | 1 |
| 6 | 2 |
| 10 | 2 |

A full block of equal-sized packets adds about 20% in parity plus framing.
An isolated packet costs a second packet when the timer fires. Repair packets
are sized for the largest datagram in the block, so mixed sizes can cost more.

If recovered requests arrive too late, shorten the client's
`flush-interval-ms`. This helps short bursts but can cost more bandwidth.
For sustained traffic, smaller blocks can generate repairs sooner.
Reduce `data-shards` on **both** peers and check the new parity overhead.

### Packet size and KCP

The maximum original datagram is **`send-mtu` minus 60 bytes**. Allow 20
bytes for IPv4, 8 for UDP and 32 for standalone FEC. A budget of `1500`
leaves **1440 bytes**. A budget of `60` allows only empty datagrams.
The sender drops larger datagrams whole. A peer's own `send-mtu` limits
only what it sends.

For a 1500-byte IPv6 path, set `send-mtu` to `1480` to leave space for
the larger IP header. Account for other encapsulation separately.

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
| No replies | Check that the application sends to `18080` and the connector targets the gateway's FEC port `19000`. Check the service separately. |
| A small request works but a large one disappears | Check the original datagram size against the client's outgoing budget. Check the server's budget for large replies. |
| Recovery is intermittent | Keep all shards on one path. For weighted destinations, use `"balance-mode": "connection"` in [UdpConnector](../UdpConnector/description.md). |
| Loss grows after enabling FEC | Check that the link has room for the repair traffic. Reduce parity or the application rate if the link is saturated. |

## Line state and limits

Each FEC node borrows its UDP line and keeps separate send and receive
state. Use **one peer per line**. When the peer's sender ID changes, the
receiver clears the previous sender's block history and ignores packets
from the last eight retired IDs. See [replies across a client restart](../FecServer/description.md#line-state-and-limits).

The receiver tracks duplicates across 64 recent blocks. It keeps data for
fewer blocks. The limits below apply **per line on each peer** and depend
on `misc.ram-profile` in `core.json`.

| RAM profile | Incomplete receive blocks | Retained shard data | Queued output bytes | Output buffer allocation charge |
| --- | ---: | ---: | ---: | ---: |
| `minimal`, `ultralow` or `0..2` | 4 | 2 MiB | 2 MiB | 8 MiB |
| `client`, `client-larger`, `server` or `3..6` | 8 | 8 MiB | 8 MiB | 32 MiB |

The two output queues share the output limits. Each queued datagram
counts toward both the packet bytes and the memory allocated for its
buffer. The sender also keeps up to one partial block. Temporary memory
for coding grows with the number of shards and the largest datagram.

When the receiver runs out of block slots, it evicts the oldest incomplete
block. If the next shard would exceed the retained byte limit, the receiver
stops repairing that shard's block. In either case, just as on timeout,
an unseen original in the 64-block window can still pass through.

### Sizing a receive block

For a full block of two or more equal-sized originals, recovering one
loss requires `data-shards × (payload bytes + 2)` bytes of retained
shard data. Each shard includes two bytes for the coded length. Other
incomplete blocks share the same capacity.

For example, consider 64 data shards and 2 repairs with 32,768-byte
originals. The sender can accept them with `send-mtu` set to `32828`.
If one goes missing, the receiver needs 63 originals and one repair.
Those 64 shards take `64 × 32,770 = 2,097,280` bytes. That exceeds the
`minimal` profile's 2 MiB limit by **128 bytes**. Even with both repairs
available, this block cannot be recovered. Reduce the block size on both
peers or choose a larger profile on the receiver.

### Closing a line

At Finish the node forwards queued datagrams while the remaining side
can accept them. It drops the rest, cancels the timer and discards any
partial block without generating more repairs.

## Node metadata

Both nodes disable splice for the chain because coding needs access to
the datagram bytes.

| Property | Value |
| --- | --- |
| Node flags | `kNodeFlagBlocksSplice` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Datagram` |
| `layer_group_next_node` | `kNodeLayer4Datagram` |
| `required_padding_left` | `0` bytes |
