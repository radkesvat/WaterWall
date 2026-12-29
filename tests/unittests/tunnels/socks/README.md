# SOCKS ordinary and splice boundaries

SOCKS parser fixtures also use real private pipes and resident prefixes for mixed
handshake input, coalesced application tails, parser reentry, rejection, and FIFO
release. Ready TCP cases check that both directions retain the original splice
buffer. UDP cases verify complete ordinary decoding/framing and the read
preferences of application, control, relay and backend lines, including UDP-only
Init and mixed-service UDP ASSOCIATE selection. The
`socks5{client,server}_tcp_{auth,noauth}_splice_{true,false}` integration cases use
external socket peers, local-only client DNS, large post-negotiation transfers,
and positive pipe-to-TCP syscall evidence; disabled cases require no successful
splice calls.
The `socks5{client,server}_udp_ordinary_reads` cases exercise real UDP
associations with splice enabled globally and require that their TCP control
and UDP sockets make no splice attempts. The client queues an initial burst
including an empty datagram before the proxy answers.

The native fixtures are [socks5client_reply_input_test.c](socks5client_reply_input_test.c),
[socks5server_control_input_test.c](socks5server_control_input_test.c), and
[socks_est_flow_test.c](socks_est_flow_test.c). They also cover Init/Est reentry,
idempotent TCP holds, blocked direct TCP uploads, replay interrupted by
a new hold, reply-before-body ordering, UDP startup thresholds, overlapping
control and relay pressure, and the separate dispatcher and UDP queue limits.
The UDP companion case also queues a datagram while one transport is held and
releases it in the same worker turn. The FIFO must drain even when that hold
has already cleared by the time the transport's decision runs.
TCP payloads queued during server CONNECT Init or the client reply tail stay
ordered across handoff, even for large bursts and pipe-backed buffers.
The shared [client](socks5client_lines.h) and [server](socks5server_lines.h)
helpers install real flow handlers before indexing the mock endpoints. After
negotiation, the direct TCP slot stays attached for transparent forwarding.
The UDP application and each carrier stay active. Last-write tests queue 63,
64 and 65 Est events and apply a hold on the final write. The source sees
the hold across a worker yield. Stop can cancel a pending application wake before relay output.
The [socket fixture](../../../socks5_splice_integration.py) documents its exact CTest variants.

The UDP flow test withholds relay Est through the first drain.
`blockRelayReplay()` holds relay input before the application wake.
Check that the application producer pauses and its queue keeps the
datagrams and their storage charge until both the relay and control
holds clear. Closing either side while parked
must retire the association without delivering the blocked datagram.
The [Router case](../../../l4_payload_topology_test.py) combines a client route
that waits for payload with a server selected by a rule. The
[identity fixture](socks5server_udp_identity_test.c) keeps multiple ingress
users and forces hash collisions. It compares the complete SOCKS header
against the request after a backend override and reversed delivery, including
an empty response. Two clients can use the same backend without sharing a
remote line. The first client also keeps separate lines for two destinations.

## UDP startup defaults

In a Linux loopback check, the proxy delayed the method reply by 25 ms.
Each burst started on a fresh association. All five runs delivered the same
ordered packet counts. A final datagram sent after each burst also arrived.

| Startup pause thresholds | 64 × 256 B | 48 × 1,200 B | 16 × 4,096 B |
| --- | ---: | ---: | ---: |
| First packet | 1 | 1 | 1 |
| 16 packets or 16 KiB | 16 | 14 | 4 |
| 32 packets or 32 KiB | 32 | 28 | 8 |
| 64 packets or 64 KiB | 64 | 48 | 16 |
| 128 packets or 128 KiB | 64 | 48 | 16 |

Keep 64 packets or 64 KiB as the smallest tested pair that delivered all
three bursts. The check measures startup delivery only. The independent
storage threshold can apply earlier for larger buffer allocations.
