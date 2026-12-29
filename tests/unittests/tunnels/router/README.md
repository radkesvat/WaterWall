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
It verifies transparent forwarding and zeroed state on the default route,
inherited pressure, ordered replay during a hold, delivery of large
buffers queued during branch Init, and Finish on a borrowed line. When a
configured route selects the same entry as `next`, Router can become transparent
while SniffRouter keeps its routing state. The fixture also checks Router's
internal DomainResolver capability. Both routers replay the classification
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
