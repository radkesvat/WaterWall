# UDP socket association coverage

The [UdpConnector fixture](udpconnector_sockets_test.c) builds a source, the
real private DomainResolver and the borrowed connector. The
`waterwall.udpconnector_sockets_unit` case uses bound UDP sockets.
`waterwall.udpconnector_activity_unit` substitutes
[local socket pairs](../../../support/c/fixtures/protocols/udp_local_socket.h)
on Linux to inject descriptor and ephemeral port exhaustion, bind failures
and adoption refusal. This covers both families independently of the host
network configuration. Both cases use deterministic balancing. On Linux
the fixture records the chosen address and descriptor. It controls the
low-level send result to simulate transient loss and terminal writes.

- Use the controlled draw in `testPacketWeights` to select A and B on one
  line and deliver their replies in reverse order. A name with DNS disabled
  and a wildcard address between them must contribute no weight.
  `testSelectors` checks both context sources, duplicate peers and a
  stable random port.
- `testPrivateSockets` and `testMixedFamily` check independent lines to one
  peer, address, port and scope filtering, and cancellation of both sockets
  on failure. A reply is eligible only after a successful send to its
  endpoint on that line. `testInterfaceFallback` disables device binding
  on Linux to check the interface IPv4 constraint together with `source-ip`.
  It uses the loopback interface in the namespace harness.
- `testReceiveBeforeEst` queues a reply behind Est and checks delivery and
  cancellation. `testReceiveBurst` parks a datagram already submitted to
  WW and checks FIFO order, empty datagram accounting, pressure and
  [worker rotation](../../../support/c/fixtures/protocols/adapter_feedback.h)
  while later replies wait in the adapter.
- The [activity cases](udpconnector_activity.h) check empty sends and
  receives, failed writes, deadline admission and independent expiry.
  `testTerminalWrite` checks WIO reclamation and `testQuiesce` covers both
  neighbor orders. `testStaleClose` reuses a descriptor to check that a
  pending close cannot affect its new WIO generation. The [managed line fixture](../../../support/c/fixtures/managed_lines.h)
  checks final references, participant retirement and slot cleanup.

The [DNS setup tests](../domainresolver/domainresolver_udp_setup_test.c)
intercept final writes and hold lookup completion. They exercise preparation
of the full candidate list and replay through the connector. Select
`domainresolver_udp_local_setup_unit` for the local socket variants.

The [listener fixture](udplistener_dynamic_endpoint_test.c) wraps the return
of a stack-backed filtered input to check that the first refused packet
settles once. Its dynamic cases close a generation handle from an active
consumer Init or scoped decision on that same peer line and exercise
delivery, cancellation, refusal and a competing Finish.
The [Mux drain test](udplistener_mux_shutdown_order_test.c)
substitutes the TCP destination offer of the framing stage. Mux creates its
own parent, and the source and parent retire independently.

For actual datagrams use the namespace probes
[udp_listener_wildcard_reply_source](../../../cases/udp_listener_wildcard_reply_source/README.md)
and [tcpudp_shared_port_probe](../../../cases/tcpudp_shared_port_probe/README.md).
The [SOCKS probes](../../../cmake/integration/socks.cmake) cover overlapping
clients, late replies and weighted backends. Verify the original requested
endpoint in the SOCKS header for each reply.

The isolated [DNS transport fixture](../../../domainresolver_transport_integration.py)
sends SOCKS datagrams through a payload-dependent Router to fixed numeric
and named peers. It checks the receiving socket, logical SOCKS header and
cancellation of a final unanswered lookup. The balancing cases withhold
the last answer to verify that traffic waits for setup.

The same fixture compares two rejection points. A synchronous BlackHole
after SOCKS Init must return one failure. A private DNS line runs on a
later dispatch turn, so SOCKS admits the stream first. Rejection there
must close that stream without any more replies. Both routes require zero
DNS queries and no connection in the service backlog after shutdown.
