# KeepAlive framing and watchdog

KeepAlive
fixtures check ordinary and pipe bodies, fixed-header-only reads, large frame
splitting, nested FIFO, ping/pong, advisory holds, due timer output and callback-close
cleanup. Both sides also compile the actual framing and buffer sources with
`WW_HAVE_SPLICE=0`. The `framed_{constant,port,v1,v2,keepalive,keepalive_client,keepalive_server}_splice_{true,false}`
socket cases exercise HeaderServer modes and a TCP-connected KeepAlive pair,
checking exact bidirectional bytes, positive endpoint pipe-to-TCP transfers,
disabled splice and orderly shutdown. External KeepAlive peers send 6 MiB across
complete 1 MiB frames in each decoding direction. Native cases cover the 1 MiB boundary,
32-bit length rejection, five-byte header fragments and a maximum frame
delivered through many real pipes with complete ordinary fallback.
`testTruncatedFrame` checks both a retained partial header and an owed
body with no unread input. A partial Ping must never produce a Pong.
`testPingBurst` queues 4,097 replies and reopens a second line's reader
after the first yield. The reader must receive its message on the next
worker turn while the Pong burst still has replies queued. Both lines
must release their buffer charges.

The optional KeepAliveClient watchdog has native coverage for exact reply
deadlines, one outstanding ping, fragmented ordinary/pipe pongs, reentrant replies,
late and nonempty pongs, transport Est, overlapping holds, pending-frame
cleanup on timeout, disabled behavior and strict settings validation.
`testPongDuringSweep` queues a reply, then advances the clock from a second
line in the same sweep. The first reply's submission time decides whether it
beat the deadline. Separate
idle items verify that a timely pong cancels only its watchdog, waiting never
extends a reply deadline, and a tolerance shorter than the ping interval expires
independently of probes or pressure. Due probes and ready Pong replies proceed
while the producer is paused. Holds are idempotent in both directions. Nested
Ping input waits behind the active reply without a separate control queue.
The orderly-shutdown fixture checks embedded allocation and zero initialization
for four worker slots, then exercises two client instances across two workers,
checking independent idle tables, exact-line removal, surviving-line pings and
line references. It checks close requests for the current line and an
unvisited due sibling, lazy table timer failure and owner-worker table destruction
with line cleanup before or after quiescence. A stop request during Est lets
that callback finish installing its timer. After worker quiescence the dispatcher
refuses a late Est before it can create a timer or reach the line owner.
The `framed_keepalive_client_{watchdog,timeout}_splice_{true,false}` socket
cases check large transfers and continued pings after timely replies, closure of
both TCP endpoints after a missing reply, and orderly shutdown.

See [keepalive_splice_test.c](keepalive_splice_test.c) for the native fixture and exact CTest variants.

HeaderServer framing is described beside [headerserver_est_ordering_test.c](../header/headerserver_est_ordering_test.c); the shared socket driver is [framed_splice_integration.py](../../../framed_splice_integration.py).
