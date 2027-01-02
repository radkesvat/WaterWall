# Ping variants in the packet report

`PacketGenerator → PacketCounter` runs in process on four workers. Both nodes
select UDP and enable `include-ping-variants`. Each of two source addresses
has two repeats, so two workers contribute to each source's counts.

[Packet analysis](../../README.md#runner-verdicts) case
`waterwall.packet_analysis_ping_variants` expects 44 IPv4 packets with zero
loss and zero unexpected arrivals. The report must include protocols 1, 58
and 41 automatically and distinguish all ten variants, including the three
requests with deliberately incorrect checksums.
