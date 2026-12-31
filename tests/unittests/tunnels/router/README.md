# Router topology and splice coverage

[The ownership fixture](router_chain_ownership_test.c) runs as
`waterwall.router_chain_ownership_unit`. It builds the same routes in forward
and reverse declaration order, including repeated references to the default
and a named branch. Both selectors must enter through all private helpers.
A conflicting predecessor or a cycle between named branches must fail
before WaterWall publishes any chain or selected entry. The layer check also
rejects a packet-only helper at the entry to a normal connection branch.

## Dispatch and splice

`waterwall.router_splice_unit` exercises Router and SniffRouter with ordinary,
private-pipe and resident-prefix-plus-pipe input: split sniffing, exact initial
replay, opaque forwarding in both directions, metadata-only Init commitment,
complete oversized headers, and Finish during retained input or branch callbacks.
Both routers must clear their state and forward transparently on the default
route, a named alternate and an explicit match for `next`. SniffRouter must
cancel its classification deadline before branch Init.
`testSelectedReaderDeparture()` holds the alternate branch during Init.
The writer must see the gate through the router until the branch accepts
the replay. In each direction, endpoint EOF then seals the reader's edge
while an earlier write still waits. The writer must observe the departure
and the write must arrive before Finish.

The fixture also checks inherited pressure, large buffers queued during
branch Init, Finish on a borrowed line and Router's internal DomainResolver
capability. Both routers replay the classification
batch and reentrant datagrams, including an empty one, with the endpoint
and pin state chosen by branch Init. In `testDatagramSelection()` the branch
holds input after the first datagram. The creator tries to transfer the
queued charge to a new budget, first one byte short and then at exact fit.
Releasing the hold must preserve order and leave both budgets empty.
The shared input fixture checks exact byte and retained buffer limits,
overflow and cleanup. Run it in both
`linux-unit-debug` and `linux-unit-release`. The existing node-layer units cover
both routers' metadata and whole-chain eligibility, including an unselected
blocking branch, disabled splice and unsupported builds.

The native Linux `waterwall.{router_metadata,router_sniff,router_resolve,sniffrouter}_tcp_splice_{true,false}`
cases use external loopback socket peers through the namespace harness. They
verify target/default selection, exact setup replay, bidirectional opaque bytes
and orderly shutdown. `strace` requires successful pipe-to-socket transfers in
both directions when enabled and no successful splice calls when disabled.

Sources: [router_splice_test.c](router_splice_test.c), [router_sniffing_test.c](router_sniffing_test.c); socket fixture: [router_splice_integration.py](../../../router_splice_integration.py).
