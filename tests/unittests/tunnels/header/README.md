# HeaderServer framing and Est ordering

The [native fixture](headerserver_est_ordering_test.c) checks real-pipe split
port/PROXY headers, TCP/UDP protocol headers, coalesced tails, nested initialization
input and established forwarding. The one-byte protocol header publishes exact TCP
or UDP to the next Init and preserves the source and destination endpoint. Invalid
protocol bytes close the line. The line-mark case splits a 16-byte mark across two
deliveries, checks that the next Init sees the complete mark with TCP, and verifies
that only the trailing payload reaches the branch. The fixture also checks repeated
Est and idempotent holds, retirement after the initial tail drains, zeroed state and
transparent forwarding through the original hop. Cases with two lines competing for one dispatch quantum exercise delayed Init and FIFO order on a separate line.
A response and close during startup must also survive a worker yield. The previous mock owns the normal line. HeaderServer
and the next mock borrow it, with a held reference for post-Finish observations.

`testProxyOptions` covers the largest PROXY v2 address block, including
options spanning several arrivals. The source must stay unchanged until
the final byte. Finish during the skip fails even if the WaterWall
cursor has no bytes left. `testTruncatedHeader` covers the retained prefix.

For a constant UDP port, a companion queues Init and datagrams together,
including an empty datagram. The next selector sees the configured port at
Init. Its final choice must survive both queued and later input after
HeaderServer becomes transparent. The
[VLESS loopback fixture](../../../vlessserver_splice_integration.py) also
binds both requested and configured ports and checks the receiving socket
in connection and packet balance modes.

The [HeaderClient component cases](../easy/easy_nodes_splice_header.c) exercise
source and destination protocol selection, inherited and configured marks,
missing or invalid marks, and one-time insertion with ordinary and splice
buffers. They check that callbacks from next Init can change the line metadata
without changing the header already selected for transmission. A second payload
submitted while the first handoff is on the stack must stay unmodified. A
short physical or advertised reservation must reject the first write locally.

The [framed socket fixture](../../../framed_splice_integration.py) exercises
constant, port, PROXY v1/v2 and paired HeaderClient/HeaderServer protocol modes
through private network namespaces with real TCP peers, exact bidirectional bytes
and enabled/disabled splice evidence.


The same driver checks the ordinary `Template → LoggerTunnel` path and a second
listener ending in active `BlackHole` in `waterwall.framed_observer_splice_{false,true}`.
It compares both log files with the transmitted byte streams, checks that the
active sink closes immediately and requires no successful splice calls even
when splice is enabled globally. The observer path requires ordinary buffers.
