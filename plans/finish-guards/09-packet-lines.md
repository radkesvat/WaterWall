# Packet lines, bridges and packet endpoints

Apply the [shared instructions](README.md). Edit only first-party production code in these directories and the one named core file.

```text
tunnels/PacketsToConnection
tunnels/ConnectionToPackets
tunnels/PacketsToStream
tunnels/StreamToPackets
tunnels/PacketSplitStream
tunnels/PacketGenerator
tunnels/PacketCounter
tunnels/IpManipulator
tunnels/IpOverrider
tunnels/TunDevice
tunnels/Bgp4Client
tunnels/Bgp4Server
tunnels/PingClient
tunnels/PingServer
tunnels/Ping6Client
tunnels/Ping6Server
tunnels/WireGuardClient
tunnels/WireGuardServer
tunnels/FakeTcpHeaderClient
tunnels/FakeTcpHeaderServer
tunnels/Internals/Bgp4Common
tunnels/Internals/Ipv4StreamCodec
tunnels/Internals/PingCommon
tunnels/Internals/SynReply
tunnels/Internals/FakeTcpHeaderCommon
tunnels/Internals/WireGuardCommon
ww/net/packet_affinity.c
```

For every node inspect callback registration, including inherited defaults. Use Part 4 to classify what each direction does on the worker packet line: reject an impossible lifecycle event, forward Finish, or absorb it after local cleanup. A worker packet line survives runtime Finish and only the chain destroys it. Trace bridge-created normal lines separately. Implement guard removals where the sole excluded path is a duplicate same-side terminal entry. Keep the framework defaults outside the listed file read-only.

Start with the cleared-tunnel check in `ConnectionToPackets/upstream/fin.c`. Trace network-originated close, PCB detach, worker drain and the adjacent sender to determine whether a first Finish can reach already-cleared state. Compare the network, downstream, pending-limit and stop callers of `ptcCloseOwnedLine()` in PacketsToConnection. In PacketsToStream trace the worker slot and replacement schedule before changing any check on the outgoing stream's identity. Follow both directions through StreamToPackets and PacketSplitStream.

Trace `flowAffinityTunnelFinishUp/Down` to queue closure in `ww/net/packet_affinity.c`, including the non-packet forwarding path, an outstanding dispatch token and its task-or-cancel settlement. Check PacketGenerator's timer and publication gate, WireGuard's owned carrier and borrowed ingress registrations, and reentrant reply generation in the packet transforms. Inspect the BGP, ping, fake-TCP and shared codec paths as well as TunDevice callbacks. Publication after Finish, a sibling carrier closing, and a late worker callback each require independent reasoning.

For later verification identify relevant cases for lwIP network versus adjacent close, stream bridge replacement or stop, packet-affinity cancellation, and WireGuard carrier or endpoint retirement. Include packet-generator shutdown and a transform's nested Finish during forwarding when affected. Leave builds and tests to the maintainer.
