# TCP bridge progress with a blocked reader

[`waterwall.connection_to_packets_slow_reader_probe`](../../README.md#runner-verdicts)
runs on private Linux loopback with one worker. This puts both connections
on the same packet line and lwIP engine.

```text
TcpListener → ConnectionToPackets → PacketsToConnection → Router → TcpConnector
```

The client and the service each leave a 12 MiB request unread in turn.
The sender fills the path until a write blocks. The 128 KiB socket
buffers let the transfer reach that point while keeping the local TCP
windows large enough for recovery.

While the sender is still blocked, the reader must deliver a 4 MiB reply
and a second connection must complete a round trip. The reply exceeds
lwIP's 2 MiB send capacity, so it depends on acknowledgments passing
through the busy packet path. Only then can the reader resume. Check the
complete request and reply byte for byte and use trailing markers to catch
extra bytes. A timeout, premature EOF or failure to block fails the probe.

The probe observes the two endpoints. The [native bridge fixtures](../../unittests/tunnels/packet_bridges/)
check the exact receive credit and window updates.
