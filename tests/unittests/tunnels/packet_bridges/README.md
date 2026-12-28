# StreamToPackets return carriers

The [ownership fixture](streamtopackets_ownership_test.c) runs as
`waterwall.streamtopackets_ownership_unit` in the [native unit presets](../../README.md)
and under ThreadSanitizer. It uses four worker loops, a stream creator,
the bridge and a packet sink.

In `caseConcurrentSelectionAndClose()`, worker 0 validates a pooled stream
and keeps an observation reference. A second thread bound to worker 1
selects that stream for a return packet. A barrier compiled only into this
test stops the selector under the registry read lock just before it retains
the allocation. The creator reaches the same barrier before requesting close.
Both waits have a five-second deadline.

The creator retires its slot and decrements the participant count before
the bridge takes the registry write lock during cleanup. Checking logical life
on the selector thread would race those updates. The selector releases the
read lock without waiting for Finish. After joining the selector, the test
checks that only the selection and observer references remain on the dead line.
A new stream from the same source must reject the old generation's write.
The buffer ledger and line pool must balance after settlement.

`caseTakeoverCancelsUnpublishedTraffic()` replaces the selected generation
while a write waits for its owner turn or receiver admission. Releasing the
old gate must leave the new owner's packets and routes untouched.

## lwIP normal flows

The [TCP peer](tcp_write_peer.h) injects acknowledgements against a short
send window. Both scheduling fixtures start three 16 KiB writes, check
that two remain in WW during the first partial send and close from either
side. A wrapped monotonic clock lets the ACK arrive at the deadline before
the timer sweep. For the Abort case, hold the worker operation open until
the ACK returns. Both cases must account for the acknowledged prefix without
a new `tcp_write`, clean up once and leave the packet line usable. A fresh
connection on that worker gets an ACK one millisecond before its deadline.
Check the last suffix after handoff and every byte before FIN. Reset and
drain-budget refusal must cancel the remaining work. The
[receive fixture](packetstoconnection_receive_batch_test.c) checks receive
credit below high water and a complete window preceding FIN on an already
backlogged line. The shared `kPeerFinWithTail` case keeps a second receive
in the bridge while the opposite writer needs an ACK. Releasing it must
preserve the first deadline. Expiry or Abort cancels the suffix.

The [PTC scheduling fixture](packetstoconnection_schedule_rejection_test.c)
also retires a source range containing a closing, an aborting and an active
flow. Deliver or cancel the single post-cleanup continuation. Both paths
must settle the coordinator once and preserve the unrelated source.
