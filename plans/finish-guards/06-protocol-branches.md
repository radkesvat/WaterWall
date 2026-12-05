# Trojan, VLESS, VMess and fallback replay

Apply the [shared instructions](README.md). Edit only first-party production code in these directories.

```text
tunnels/TrojanClient
tunnels/TrojanServer
tunnels/VlessClient
tunnels/VlessServer
tunnels/VmessClient
tunnels/VmessServer
tunnels/Internals/TrojanCommon
tunnels/Internals/VlessCommon
tunnels/Internals/VmessCommon
tunnels/Internals/FallbackReplay
```

Follow both registered `Finish` callbacks in each node to its close helpers. Start with the early `PhaseClosed` returns in the Trojan and VLESS client `common/lifecycle.c` files. Find every caller, including local failures. Trace direct TCP, a borrowed UDP application line, and its separately owned TCP carrier. For each phase test determine who set the phase, which line still exists, and which side can enter the helper next. Remove a redundant guard when its only trigger would be a second terminal notification from the same side on the same line.

On the server side follow both the frontend and each owned UDP remote through initialization, fallback selection, peer removal and close. Trace the server `PhaseClosing` checks through an outward call on a different line. In VMess inspect the close context, the optional termination record and the writes to `prev_finished` and `next_finished`. An opposite-side Finish during the final payload can change which side the outer close must notify.

Trace `fallbackReplayCloseFromPrev()` and `fallbackReplayAbsorbBranchFinish()` through their callers, including consumers outside these directories as read-only dependencies. A fallback branch can finish for the first time while it receives a final replay batch after the frontend has finished. Preserve that route and its buffer ownership. Scan the shared protocol code for other terminal entry points and report the evidence for each removal.

For later verification identify the applicable fallback-finish-lifetime fixtures, VMess runtime close cases and client/server UDP companion cases. Cover direct close from each side, remote loss during frontend teardown, and a branch closing during its final replay. Leave builds and tests to the maintainer.
