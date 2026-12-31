# Reliable UDP slow readers and block echo

These [loopback probes](../../README.md#runner-verdicts) use one worker
in a private network namespace. Each uses the following chain with the
corresponding protocol endpoints.

```text
TcpListener → client node → UdpConnector
UdpListener → server node → TcpConnector → block echo service
```

| Test | Node pair | Settings |
| --- | --- | --- |
| [`waterwall.kcp_block_echo_probe`](config.json) | KcpClient and KcpServer | Default KCP settings |
| [`waterwall.enet_slow_reader_probe`](../enet_slow_reader_probe/config.json) | EnetClient and EnetServer | Default ENet settings |
| [`waterwall.gns_slow_reader_probe`](../gns_slow_reader_probe/config.json) | GnsClient and GnsServer | 10 MiB/s on both ends so the reply fits the two-second test deadline |
| [`waterwall.quic_slow_reader_probe`](../quic_slow_reader_probe/config.json) | QuicClient and QuicServer | The probe runner supplies the local TLS identity |

First, each end in turn leaves a 192 KiB request unread. Its entire
768 KiB reply must arrive before reads resume. The shared fixture in
[stream_progress.py](../../support/python/wwtest/fixtures/stream_progress.py) checks both
transfers and starts a fresh connection for the block echo.

The client then uploads two distinct 4 MiB blocks while continuously reading
the reply. The service reads one block at a time and writes it back in full
before consuming the next. It waits for the second block to start arriving
and leaves it unread for 100 ms before writing the first reply. Small TCP
buffers let the unread upload put pressure on the service connection while
acknowledgements for the reply still need to reach the server node.

The transfer must finish within 40 seconds, allowing a stalled session to
reach KCP's default 30-second receive deadline. The probe checks the complete
byte sequence at both ends and exchanges a final marker to catch extra bytes.
An early EOF, reset, timeout or mismatch fails the case.
