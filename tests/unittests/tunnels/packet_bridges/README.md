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
the bridge takes the registry write lock in Finish. Checking logical life
on the selector thread would race those updates. The selector releases the
read lock without waiting for Finish. After joining the selector, the test
checks that only the selection and observer references remain on the dead line.
A new stream from the same source must reject the old generation's write.
The buffer ledger and line pool must balance after settlement.
