# TCP adapter admission and close

`waterwall.tcp_write_queue_unit` wraps connect on a nonblocking socketpair.
The kernel can already send bytes, so an early write is visible before a
deferred connect result reaches the owner. Cases include delayed and
immediate success, cancellation, ordinary and private-pipe FIFO order,
bounded turns, and overflow with or without a started write. In
`testWrappedGrowth()` a completion appends three writes while the original
tail is pending. The deque wraps and grows, and the next turn must send
the new bytes in order with their original charge intact.

The [ordered EOF cases](tcp_ordered_eof.h) use nonblocking socketpairs and
controlled sends for both adapters. The test read wrapper consumes one marker
as EOF while preserving real read and write readiness. The loopback cases below
use actual peer shutdown. In `runOptimisticRead()`, a hold begins after the
socket starts reading. The next receive can report EOF or hand off one byte.
A second byte stays on the socket until the first drains and the retry runs.
`runLateEOFWatch()` requests EOF detection as a handshake replays under
an existing hold. It uses a real socketpair shutdown because a peek would
see the controlled marker as data. Check both idle EOF and a byte queued
ahead of FIN that must wait for the read retry.

`runClosingRead()` makes the first consumer close or abort while the adapter
forwards a read. Both cases check the socket before returning from the WIO
callback and verify one cleanup afterward. The Abort case applies pressure
between arming the read and delivering it.

`runYieldedPressure()` queues the second write either before the first
delivery or after it blocks. Check the original charge and grant, and look
for an active producer hold at settlement. Replay can end with a short
write or an empty buffer. The writer retry submits one final write and
closes the sender.

The EOF matrix checks both readiness orders, expiry, reset, grant refusal,
worker drain and successful or refused transfer of the last suffix.
`runBulkReplay()` advances a controlled clock during a four-MiB upload.
`runSplitResponse()` records the bytes of a confirmed fallback response
across both simulated drains and counts write shutdowns. The
[loopback probe](../../../cases/fallback_halfclose_probe/probe.py)
checks the actual headers and body before EOF.
The close callback checks the error and write budget while the
descriptor is live. A terminal loss severs the socket association at once
and cancels pending input before the next ordinary callback.

The [feedback fixture](../../../support/c/fixtures/protocols/adapter_feedback.h)
fills one worker quantum with unrelated runnable lines and leaves a known
number of turns pending. Connector Est and listener Init run inside an
admitted callback, in a real wake and ahead of the outstanding fairness
wake. Enter the listener through `wloopInvokeNormalCallback()` or a normal
event so queued replies wait for the whole accept callback.

`runAcceptedAdmissionCase()` separates three cases. A listener whose stop
gate is closed refuses a queued accept. A forced timer refusal releases
the socket. A stop request during timer setup lets the accept finish and
the next poll checkpoint closes admission. `runLateInitCase()` checks an
already quiescent connector separately from timer refusal before socket
attachment and a synchronous connect failure afterward.

The [Mux case](tcp_listener_mux_startup.h) adds a child to an already pressured
parent. Check an early read across queued Init and decode the parent's
Open and Data records in order. A resolver/connector composition
covers DNS and literal payload admission before Est. The fixture controls DNS
completion and socket-connect timing while writes use real sockets. Submit
in-flight input explicitly because pending DNS can pause reads during Init.
A clean source EOF preserves the accepted upload through resolution and
replay. A reset cancels it. Close dispatcher admission and drain parked
work before releasing the loop.

Both adapters exercise bounded socket cleanup on normal Finish. The peer receives
queued bytes before EOF and can still send input that the detached socket discards
locally. Peer EOF, idle or absolute expiry, and worker stop release the descriptor.
The tests also cover ordinary disposal with normal linger disabled or the fallback
marker cleared. During connect, cancel an unused dial and keep a dial
with outstanding writes through its last completion. Suppress Est, reads
and retries toward the sealed source.

`waterwall.tcplistener_paused_eof` and `waterwall.tcpconnector_paused_eof` run
the same fixtures with IPv4 loopback sockets in the network namespace harness.
The adapter sends 131,072 patterned bytes and finishes with reads paused and
outstanding writes. The peer checks the full body and EOF for normal linger and
for the confirmed fallback exception. Both cases discard a byte queued before
Finish and additional input sent after the peer receives EOF. The ordinary-close
controls check descriptor and idle-entry removal with and without unread input,
and confirm complete body and EOF when the receive queue is empty.

`waterwall.tcpconnector_paused_eof` also checks a peer that speaks first.
The fixture waits for the greeting to become readable before the event loop
processes connect completion. It checks ordinary startup, a hold released
during connect both directly and behind a worker yield, and a hold through
Est. Each case must deliver one Est followed by the exact five greeting bytes,
even if they arrive in separate payloads.

`waterwall.tcp_close_linger_settings_unit` exercises both TCP constructors, both
combined TCP/UDP constructors, and opposite values on the two endpoints of a
single chain.

```bash
ctest --test-dir build/linux-unit-tests -C Debug --output-on-failure --no-tests=error \
  -R '^waterwall\.(tcp(listener|connector)_(pause_close_unit|ordered_eof_unit|paused_eof)|tcp_close_linger_settings_unit|tcp_write_queue_unit)$'
```

See [tcp_adapter_pause_close_test.c](tcp_adapter_pause_close_test.c) for the native fixture and exact CTest variants.
