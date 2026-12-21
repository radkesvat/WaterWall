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

The creator clears its bit before the bridge takes the registry write lock
in Finish. The two slots share a mask word. Reading that word at the retain
would race the clear. The selector must release the read lock without
waiting for Finish. After joining the selector, the test checks that just the
selection and observer references remain on the dead line. A new stream
from the same source must reject the old generation's write. The buffer
ledger and line pool must balance after settlement.
