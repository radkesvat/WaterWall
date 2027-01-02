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
datagram-capable neighbor. Omit `settings` for the defaults, or use a JSON
object with plain integers. See the [settings table for both peers](../FecClient/description.md#configuration)
for all defaults and allowed ranges.

- Match `data-shards` and `parity-shards` to the client. The server drops
  packets with different counts.
- For incoming requests, set `receive-timeout-ms` longer than the client's
  flush interval to allow for network delay variation and reordering.
- For outgoing replies, choose `flush-interval-ms` and `send-mtu` locally.
  Keep the flush interval shorter than the client's receive timeout.

## How recovery works

The service can receive a recovered request after newer requests. The
server suppresses duplicates even if its output queue refused the first
copy. See the [example with two missing requests](../FecClient/description.md#how-recovery-works).

### Short bursts and bandwidth

If recovered replies arrive too late, shorten the server's
`flush-interval-ms`. With the example settings, even a single reply
generates one repair after 20 ms if the line stays open. A busy neighbor
can delay transmission. Check [repair traffic for short bursts](../FecClient/description.md#short-bursts-and-bandwidth)
before shortening the interval.

### Packet size and KCP

With the example's `send-mtu` of `1500`, the server can protect replies
up to **1440 bytes**. It drops a larger reply whole. For IPv6 or KCP,
use the [packet budget and paired KCP settings](../FecClient/description.md#packet-size-and-kcp).
On the gateway, place `FecServer` between `UdpListener` and `KcpServer`.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Packets reach `19000` but the service sees nothing | Confirm that the sender is `FecClient`, both shard counts match and the last connector points to the service on `20000`. |
| Small replies work but large ones disappear | Check the service datagram size against the server's outgoing budget. Check the client's budget for large requests. |
| Recovery is intermittent | Keep all shards on one path. For weighted destinations, use `"balance-mode": "connection"` in [UdpConnector](../UdpConnector/description.md). |
| Loss grows after enabling FEC | Check that the link has room for the repair traffic. Reduce parity or the application rate if the link is saturated. |

## Line state and limits

Use **one peer per line**. The [per-line limits and sizing example](../FecClient/description.md#line-state-and-limits)
apply on both peers. On the server, increasing `receive-timeout-ms` gives
late request shards more time to arrive but can keep more blocks in memory.
A larger timeout cannot restore a block evicted to make room.

`FecServer` stamps each reply with the current client ID when it encodes
the reply. If a client restarts on a surviving UDP line, the outcome
depends on where the reply is when the server accepts the new client ID.

| Where the reply is | What happens |
| --- | --- |
| Encoded and still in `FecServer` | The server drops its own queued output and unfinished repairs for the old peer. |
| Handed off to WaterWall or already on the network | The packet keeps its old client ID. The restarted client rejects it. |
| Still waiting for `FecServer` to encode it | A late reply to an old request can reach the server after the switch. The server stamps it with the **new** client ID. |

If this distinction matters, match replies to requests using application
IDs unique across restarts. Before the server learns a client ID, its
replies carry no client ID. A client accepts those packets only before
it starts sending requests.

## Node metadata

| Property | Value |
| --- | --- |
| Node flags | `kNodeFlagBlocksSplice` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Datagram` |
| `layer_group_next_node` | `kNodeLayer4Datagram` |
| `required_padding_left` | `0` bytes |
