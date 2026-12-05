# Routing, authentication and admission

Apply the [shared instructions](README.md) to all first-party implementation code in the following paths. Other agents own the callers and neighbors outside these paths.

```text
tunnels/APIServer
tunnels/AuthenticationClient
tunnels/AuthenticationServer
tunnels/Internals/AuthenticationCommon
tunnels/Internals/NextInitGate
tunnels/Internals/UserController
tunnels/Router
tunnels/SniffRouter
tunnels/SoftIpLimiter
tunnels/SpeedLimit
```

1. Start with `softiplimiterCloseLine()`. Trace both directional Finish wrappers and every internal rejection or sweep that can close an active line. Locate the first write to `closing`, the release of the user's reservation, the zeroing of the slot and the first call to a neighbor. Determine whether any caller can actually observe `closing` at entry. Prove separately whether the next node received Init before deciding which side to notify.
2. In `Router` and `SniffRouter`, trace closure before route selection, during branch Init or replay, and after bypass. Follow both the default and named targets. For `NextInitGate` check its consumers, including HeaderServer. Its state can disappear during neighbor Init or Payload while the borrowed line survives. Keep the guard that stops such a continuation.
3. Compare `speedlimitFinish()` in `SpeedLimit/common/line_state.c` with `usercontrollerCloseLine()` in `Internals/UserController/common/helpers.c`. Distinguish a second Finish from the original sender, the receiver closing during a final queued Payload, and an owner initiating close during another notification. Check internal closure on drain failure or quota exhaustion, independent producer holds, and whether the same shared helper runs for packet lines or for reverse Init.
4. In `AuthenticationClient`, trace the owned control line from publication through remote Finish, timeout, recovery and worker stop. Check whether each path still targets the same published control line. In `AuthenticationServer` follow protocol rejection and final response delivery into close. Trace APIServer Finish separately from externally submitted work. Exclude duplicate wire requests, account bookkeeping and admission decisions from removals unless an exact callback-entry proof applies.

Apply the proven removals across the scope. Leave builds and tests for the combined pass. Relevant later cases include Finish during deferred route Init, the receiver closing during a shaped flush, and a stale control-line timeout after reconnect. The existing `softiplimiter`, `speedlimit` and `usercontroller` unit sources provide starting points.
