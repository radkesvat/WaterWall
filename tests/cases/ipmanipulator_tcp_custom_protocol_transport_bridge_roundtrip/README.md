# IpManipulator TCP protocol swap across paired bridges

## Topology

The arrows follow the configured `next` links.

```text
tester-client → tcp-to-custom → client-bridge
reverse-in    → custom-to-tcp → server-bridge
reverse-out   → tester-server
```

The `client-bridge` and `server-bridge` pair sends the request downstream
through `custom-to-tcp`. The `reverse-in` and `reverse-out` pair turns it
upstream again so `TesterServer` receives the restored packet at the end of
the chain. Replies traverse both pairs in reverse order.

## Settings

Both `IpManipulator` nodes use `protoswap-tcp=143`. The testers exchange
six synthetic IPv4 TCP packets per worker in each direction. With
`worker-affine-flow=true`, distinct source ports keep the four flows on
their expected workers after decoding.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.ipmanipulator_tcp_custom_protocol_transport_bridge_roundtrip`

The two `IpManipulator` nodes each restore TCP in a downstream callback.
`custom-to-tcp` restores requests and `tcp-to-custom` restores replies.
Both testers verify the restored TCP headers, checksums and payloads.
