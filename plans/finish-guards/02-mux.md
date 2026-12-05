# Finish guards in the multiplexers

Follow the [shared instructions](README.md). Scan the four public Finish handlers and every terminal helper they use. Apply proven removals in the following paths.

## Writable paths

```text
tunnels/MuxClient
tunnels/MuxServer
tunnels/Internals/MuxCommon
```

1. Start with `MuxClient/upstream/fin.c` and `MuxServer/downstream/fin.c`. For each guard identify the sender, the exact child line, and who created it. MuxClient borrows its child and can receive its first Finish during parent selection before it has a CID. MuxServer owns its child. Check that each owned child is logically dead when its received Finish returns, including during parent loss or shutdown.
2. Walk both nodes' `common/helpers.c` from `HandleParentLoss`, `CloseChildKeepParent`, and the attached and detached drain paths. Trace callbacks on siblings and the parent. Record which caller supplies the notification flag for local failure and for a received transport Finish. A terminal callback on the parent may arrive during a local failure that is already sending callbacks on children.
3. Check what happens when the peer sends a Close frame for a paused child with queued data. Trace the subsequent WaterWall Finish, Resume, and worker stop. Preserve CID unlinking, queue settlement, backpressure, and the prohibition on sending another Close toward the peer. Keep checks that distinguish a legitimate first Finish from those internal transitions.
4. Remove a guard when its only trigger is an impossible second WaterWall Finish from the same sender on the same line. Inspect existing cases in `tests/unittests/tunnels/mux` for close during child startup, parent loss during fanout, and paused detached children. Report removals and retained guards with their trigger. Leave tests and builds to the maintainer.
