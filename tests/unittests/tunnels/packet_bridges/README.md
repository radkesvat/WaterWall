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
while a write waits for its owner turn or for the downstream receiver
to release its input hold. The old write must stay canceled after release.

## IPv4 carrier input

The [codec fixture](ipv4_stream_codec_test.c) feeds a managed reader
through directional dispatch. Its capture queue holds decoded results.
The [carrier fixture](ipv4_stream_input_test.c) runs the actual reader in
each bridge. Check a tiny retained prefix after a large batch and combine
it with a parked delivery under an exact byte or allocation limit. These
checks catch a retained allocation omitted from admission or pinned after
the cursor advances. A UDP test sends fragments in separate datagrams to
ensure they cannot complete one another. A TCP test closes during a yield
and checks every earlier packet before the truncated tail fails the carrier.
`testFinishWithPendingPacket()` closes a PacketsToStream carrier while
its first packet still awaits delivery. Abort must leave that packet intact
and discard the unread TCP bytes or UDP remainder. The isolated packet sink
checks the queue at every delivery, including the 4,800-packet read in
`testCloseDuringDelivery()`. No more than one batch may be outstanding.
`testDatagramReadBurst()` holds StreamToPackets input during publication.
A fresh UDP arrival is dropped at ingress. Datagrams from a batch already
accepted by a decoder must reach the packet sink once each, in order,
before the producer resumes.
`testFinishWithQueuedDatagram()` closes the carrier before the first
publication. Finish must wait for the next datagram to enter, then drain
its remaining packets over multiple turns.
`testPartialBodyAtTurnLimit()` ends a turn with only the next IPv4
header buffered. The owner has submitted its first packet and the
borrower has rejected a full batch on checksum validation. In both
cases the reader must admit the missing bytes immediately and fail
only the carrier if EOF arrives first.

## lwIP normal flows

The [task fixture](bridge_task.h) runs intercepted worker tasks in the
bridge's protected slot. Exercise a busy receiver by queuing the first
delivery on its active slot, then run the next task after the receiver
returns. Keep the enclosing worker operation open while checking order.

The [TCP peer](tcp_write_peer.h) injects acknowledgements against a short
send window. Both scheduling fixtures start three 16 KiB writes. The
uncopied part of the first write and both later deliveries must count
toward WW input. Close from either side. An ACK may wake the writer but
cannot consume input inside the stack. A wrapped monotonic clock lets
the ACK arrive at the deadline before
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
