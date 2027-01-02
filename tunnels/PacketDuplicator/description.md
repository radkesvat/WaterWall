# PacketDuplicator

`PacketDuplicator` sends one copy of every upstream IPv4 packet to each
destination in `settings.upstreams`. Each entry controls its own copy's
TTL and IPv4 header checksum. Replies from any branch go to the previous
node once each, unchanged.

## Configuration example

Set `"next": "duplicate"` on the preceding layer-3 node. Define `primary`,
`mirror` and `monitor` in the same configuration file.

```json
{
  "name": "duplicate",
  "type": "PacketDuplicator",
  "settings": {
    "upstreams": [
      { "node": "primary" },
      { "node": "mirror", "ttl": 0, "invalid-checksum": true },
      { "node": "monitor", "ttl": 255 }
    ]
  }
}
```

- `primary` receives the packet unchanged.
- `mirror` receives a copy with TTL zero and a deliberately invalid IPv4 header checksum.
- `monitor` receives a copy with TTL 255 and a recalculated IPv4 header checksum.

## Configuration

`settings.upstreams` is a required array with at least one entry. Omit
the top-level `next` on `PacketDuplicator`. Each array entry is an object
with the following fields.

| Field | Type | Default | Effect |
| --- | --- | --- | --- |
| `node` | Nonempty string | Required | Names the first node on this branch. It must accept layer-3 packets. |
| `ttl` | Integer from 0 to 255 | Incoming TTL | Replaces the IPv4 time to live with the exact value, including 0 or 255. |
| `invalid-checksum` | Boolean | `false` | When enabled, writes a random, guaranteed invalid IPv4 header checksum after applying the TTL. |

Each entry must name a different node. No entry can name the duplicator
itself. Unknown or repeated keys in `settings` or any entry cause startup
to fail.

WaterWall allows 256 tunnel instances per chain. This total includes the
preceding nodes, the duplicator, all destinations and any additional nodes
or private helpers on their paths.

## Packet handling

Each input must contain exactly one IPv4 packet in either direction. The node
drops IPv6, invalid IPv4 header lengths, truncated packets and trailing bytes.
It preserves IPv4 options and handles each fragment as a separate packet.

Setting `ttl` recalculates the IPv4 header checksum over the entire header,
including options, unless `invalid-checksum` is enabled. Omitting both options
preserves the incoming checksum, even if it is already invalid.

Neither option changes transport data. If an earlier node requested checksum
repair, the duplicator completes that repair on a copy before deliberately
invalidating its header. If repair fails, it drops only that copy.

The checksum guarantee applies when the copy enters the branch. A later
node or the operating system may recalculate the checksum or drop the packet.
