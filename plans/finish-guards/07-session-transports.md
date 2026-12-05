# Finish guards in session transports

Follow the [shared instructions](README.md). Inspect both public nodes in each family and their shared terminal handlers. Apply proven production changes inside these paths.

## Writable paths

```text
tunnels/EnetClient
tunnels/EnetServer
tunnels/GnsClient
tunnels/GnsServer
tunnels/KcpClient
tunnels/KcpServer
tunnels/QuicClient
tunnels/QuicServer
tunnels/RtmpClient
tunnels/RtmpServer
tunnels/Internals/EnetCommon
tunnels/Internals/GnsCommon
tunnels/Internals/KcpCommon
tunnels/Internals/QuicCommon
tunnels/Internals/RtmpCommon
```

1. Start in `Internals/EnetCommon/src/endpoint.c` and `Internals/GnsCommon/src/endpoint.c`. For each application and carrier Finish, trace its registered caller, the line's creator, and when the driver clears its session pointer. Distinguish teardown initiated by peer disconnect, worker quiescence, or a protocol callback from a second WaterWall Finish from the same sender.
2. In `KcpClient/downstream/fin.c`, trace the first carrier Finish that can arrive while a local terminal callback closes the application's owner. Verify who destroys that carrier if the driver pointer has already been cleared. Trace the corresponding service and carrier paths in KcpServer and the common session callbacks. Preserve wire-level close acknowledgments and retransmission handling.
3. In `Internals/QuicCommon/context.c`, trace `quicFinishApplication`, `quicFinishCarrier`, `quicPeerFinish`, and detachment during a pump. In `Internals/RtmpCommon/rtmp_tunnel.c`, examine both Finish entry points and the origin passed to `rtmpClose`. Check the first opposite-direction Finish during a paused decoded-output drain. Account for the exact line and callback direction even where both sides use the same allocation.
4. Remove only guards proven unnecessary across their reachable callers. Report any retained guard with its independent trigger and the expected owner or buffer settlement. Identify later verification for carrier loss during application close, peer disconnect during a pump, and worker stop during a deferred drain. Run no tests or builds.
