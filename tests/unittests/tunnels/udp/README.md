# UDP socket association coverage

The [UdpConnector socket-pool fixture](udpconnector_socket_pool_test.c) covers
queue publication before a producer hold and an exact shared packet DNS capacity
ceiling with empty datagrams. Its binding table and real socket peers also cover
collision, worker/instance isolation, late replies, retirement and packet-mode
multi-destination ownership. The source lists the exact CTest selection.

The [feedback fixture](../../../support/c/fixtures/protocols/adapter_feedback.h)
can leave a known number of runnable lines across the next custom-event wake. Receive two
datagrams before Est feedback, then change the live route. Check the original
route and sender for each delivered datagram, or complete disposal on an
active hold, Finish or socket loss. A hold that clears before the next
receive or private delivery must preserve the queued datagrams. A DNS completion must preserve its own pressure if a queued datagram
opens another lookup. A terminal write detaches every binding on the shared
socket before returning. Abort a blocked line with no remaining writer.
Other lines can close in order. Both UDP fixtures check that the descriptor slot
is empty and the unreferenced WIO has returned to the pool at that point.

The `udpconnector_activity_unit`, `udplistener_activity_unit` and
`domainresolver_udp_local_routes_unit` cases select
[local datagram pairs](../../../support/c/fixtures/protocols/udp_local_socket.h).
They drive controlled send results and delivery turns without opening an
Internet socket. Check expiry per logical peer, including empty datagrams,
late or canceled send receipts and a dynamic endpoint accepting its next
peer line after expiry. Use the network fixtures for real binding and routing.

Use the real [managed line fixture](../../../support/c/fixtures/managed_lines.h)
for flow. The source publishes a normal line and observes it through close.
Most socket tests drive the private DomainResolver and connector through
Init. The scoped-address and worker isolation cases isolate binding keys.
Advertise the same allocation padding in every chain sharing the test
process's splice inventory.

The [listener fixture](udplistener_dynamic_endpoint_test.c) wraps the return
of a stack-backed filtered input to check that the first refused packet
settles once. Its dynamic cases close a generation handle from an active
consumer Init or scoped decision on that same peer line and exercise
delivery, cancellation, refusal and a competing Finish.
The [Mux drain test](udplistener_mux_shutdown_order_test.c)
substitutes the TCP destination offer of the framing stage. Mux creates its
own parent, and the source and parent retire independently.

The [DNS route tests](../domainresolver/domainresolver_udp_routes_test.c)
intercept final writes and hold both kinds of resolver completion. They restore
an earlier route before the DNS answer, then change it again before delayed
connector Init. The fixed peer must survive both changes without charging
for an extra route on each queued packet. For real
datagrams, use the namespace probes
[udp_listener_wildcard_reply_source](../../../cases/udp_listener_wildcard_reply_source/README.md)
and [tcpudp_shared_port_probe](../../../cases/tcpudp_shared_port_probe/README.md).

The isolated [DNS transport fixture](../../../domainresolver_transport_integration.py)
also sends SOCKS datagrams through a payload-dependent Router to fixed numeric
and named peers in the native and direct cases. Check both the receiving socket
and the sender address in the SOCKS reply. The final request is canceled
during an unanswered lookup.

The same fixture
compares two rejection points. A synchronous BlackHole after SOCKS Init
must return one failure. A private DNS line runs on a later dispatch turn,
so SOCKS admits the stream first. Rejection there must close that stream
without any more replies. Both routes require zero DNS queries and no
connection in the service backlog after shutdown.
