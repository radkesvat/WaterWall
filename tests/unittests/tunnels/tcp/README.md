# TCP adapter admission and close

`waterwall.tcp_write_queue_unit` wraps connect on a nonblocking socketpair.
The kernel can already send bytes, so an early write is visible before a
deferred connect result reaches the owner. Cases include delayed and
immediate success, cancellation, ordinary and private-pipe FIFO order,
bounded turns, and overflow with or without a started write. In
`testWrappedGrowth()` a completion appends three writes while the original
tail is pending. The deque wraps and grows, and the next turn must send
the new bytes in order with their original charge intact.

The TCP adapter pause/close fixtures cover WIO admission before Pause,
capacity refusal for empty buffers and a Resume that submits more input and Finish.
Real socketpair writes verify retained allocation charge across partial progress, the
combined active/queued ceiling, FIFO suffix release and terminal write failure.
Two messages in one wake fail a write and submit again before the reverse Finish.
The drain case fails the second of three sends and checks that only the first
reaches the peer. A separate failure on a short write's queued remainder
exercises a backend error after the Payload handler has returned.
An injected reset inside an owner operation must retire the adapter immediately.
The close callback checks the error and write budget while the descriptor is live.
After close returns, the fixture checks the saved descriptor and loop slot.
Finish runs inline on an idle line and waits behind an earlier queued reply
on a busy line. A pending connect notification resolves its original generation
after cancellation and must find no live socket.

The [feedback fixture](../../../support/c/fixtures/protocols/adapter_feedback.h)
creates an unrelated line with a known FIFO suffix. Connector Est and listener
Init run directly, in a real wake and ahead of the outstanding fairness wake.
A peer that has stopped receiving causes the listener's queued Init reply to
fail before startup can arm a read.
The [Mux case](tcp_listener_mux_startup.h) adds a child to an already pressured
parent and counts even transient read starts. A resolver/connector composition
covers DNS and literal payload admission before Est. The fixture controls DNS
completion and socket-connect timing while writes use real sockets. Submit
in-flight input explicitly because pending DNS can pause reads during Init.
A blocked second upload waits for Resume or is canceled on Finish. Close
dispatcher admission and drain parked work before releasing the loop.

Both adapters exercise bounded socket cleanup on normal Finish. The peer receives
queued bytes before EOF and can still send input that the detached socket discards
locally. Peer EOF, idle or absolute expiry, and worker stop release the descriptor.
The tests also cover ordinary disposal with normal linger disabled or the fallback
marker cleared, and refusal during quiescence, socket errors, peer EOF, or a pending
outbound connect.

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
processes connect completion. It checks ordinary startup, Pause and Resume
during connect both directly and behind a worker yield, and Pause held through
Est. Each case must deliver one Est followed by the exact five greeting bytes,
even if they arrive in separate payloads.

`waterwall.tcp_close_linger_settings_unit` exercises both TCP constructors, both
combined TCP/UDP constructors, and opposite values on the two endpoints of a
single chain.

```bash
ctest --test-dir build/linux-unit-tests -C Debug --output-on-failure --no-tests=error \
  -R '^waterwall\.(tcp(listener|connector)_(pause_close_unit|paused_eof)|tcp_close_linger_settings_unit|tcp_write_queue_unit)$'
```

See [tcp_adapter_pause_close_test.c](tcp_adapter_pause_close_test.c) for the native fixture and exact CTest variants.
