# PacketDuplicator delivery on two workers

The generator sends six IPv4 packets in memory. The two entries in
`settings.upstreams` each receive six packets. The first copy reaches the
counter directly. On the second branch, IpOverrider changes the source from
`198.51.100.10` to `198.51.100.11` and the Bridge pair delivers the copy to
the other side of the same counter.

The [packet analysis runner](../../README.md#runner-verdicts) checks six arrivals
per source in `waterwall.packet_analysis_duplicator`. Sending both copies down
one branch would give the right total but fail the per-source checks.
PacketCounter accepts invalid checksums. `waterwall.packetduplicator_unit`
checks the actual headers, copy ownership and return path.
