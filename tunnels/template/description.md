# Template

`Template` is a minimal Layer 4 relay for developers. It borrows a normal
line from its predecessor. In `TcpListener → Template → TcpConnector`,
the listener owns the line and both adapters own their respective sockets.
The relay passes data in both directions without changing it.

## Start with the defaults

The complete [constructor](instance/create.c) is short.

```c
tunnel_t *templateTunnelCreate(node_t *node)
{
    return tunnelCreate(node, 0, 0);
}
```

The two sizes reserve zero bytes of private instance and line state. The
relay still occupies its own dispatch slot. The defaults pass `Init`
upstream, `Est` downstream and `Payload` in its original direction.
On normal lines the dispatcher propagates pressure as state. `Pause` and
`Resume` callbacks are exclusive to packet lines. WaterWall orders
`Finish` behind earlier input, propagates it and retires the relay.

`Template` declares [`kNodeFlagStreamRelay`](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/part5-tunnel-anatomy#node-flags).
On a stream, a producer can discard new bytes in either direction once
the reader beyond the relay has left. Remove this flag if an extension
still needs those bytes, for example to decode a credit grant.

## Extend the relay

Follow [the dispatcher guarantees](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/part5-tunnel-anatomy#avoiding-redundant-checks-and-state).
For each override, identify the extra work the protocol needs.

1. Set the type, layers, flags and required padding in [instance/node.c](instance/node.c).
   Keep the getter and constructor declarations in [interface.h](include/Template/interface.h).
   Add each new source file to [CMakeLists.txt](CMakeLists.txt).
2. If the protocol needs state or overrides, check the result of `tunnelCreate()`
   before accessing it. Initialize private line state in upstream `Init`
   before calling out. Keep any prepared state until the next Init runs or
   is canceled.
3. Override only the callbacks that do work. For a transform, hand off
   each output buffer once with `tunnelNextUpstreamPayload()` or
   `tunnelPrevDownstreamPayload()`. Leave unchanged signals at their defaults.
4. Register `onLineCleanup` once if the tunnel owns per-line resources.
   On received `Finish`, submit any final output toward the surviving side
   and return. If required work must continue later, defer Finish and
   complete it once. WaterWall propagates normal Finish and calls cleanup.
5. For a local orderly close, call `tunnelCloseFrom(t, line)` and return.
   If required stream bytes are lost, call `tunnelFailLine(t, line)` and return.

For a working example, [KeepAliveServer](../KeepAliveServer/instance/create.c)
parses frames from dispatcher input and uses the default pressure handling. Its
[Finish handler](../KeepAliveServer/upstream/fin.c) checks for an incomplete
frame. A tunnel that starts independent producers also needs the applicable
[shutdown hooks](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/part7-shutdown-and-signals#6-lifecycle-stages-and-external-node-abi).

## Configuration example

This fragment assumes a configured successor named `next-node`. Template
has no node-specific settings.

```json
{
  "name": "template-node",
  "type": "Template",
  "next": "next-node"
}
```

## Verification

The [relay fixture](../../tests/unittests/tunnels/easy/simple_relay_lifecycle_test.c)
checks repeated signals, payloads, and independent TCP and UDP lines closing
from opposite ends. [`testSerialLimiters()`](../../tests/unittests/tunnels/speedlimit/speedlimit_splice_test.c)
checks that replies to a departed reader leave credit for the last writes.
The two `waterwall.framed_observer_splice_*` loopback
cases exercise the configured relay with a logger. This chain uses ordinary
reads even when splice is enabled.
