# KCP direct pair

## Topology

- `speedtest-client`: `SpeedTestClient` → `kcp-client`
- `kcp-client`: `KcpClient` → `kcp-server`
- `kcp-server`: `KcpServer` → `speedtest-server`
- `speedtest-server`: `SpeedTestServer` (terminal or independently bound endpoint)

## Settings

`speedtest-client.verify-payload=true`, `speedtest-client.mode="tcp"`, `speedtest-client.direction="bidirectional"`, `speedtest-client.duration-ms=2000`, `speedtest-client.warmup-ms=250`, `speedtest-client.connection-count=1`, `speedtest-client.payload-size=32768`, `speedtest-client.json-summary=true`, `speedtest-client.terminate-on-complete=true`, `speedtest-server.json-summary=true`.

## [SpeedTestClient](../../README.md#runner-verdicts)

- `waterwall.speedtest_kcp_direct_pair`

## Short ACK batching comparison

**Keep** the automatic batch of 16 at the default 10 ms interval. With the
same Release binary and 1024-segment windows, the median combined upload and
download rates in three runs on one Linux host were as follows.

| Path | ACK every packet | Batch 16 |
| --- | ---: | ---: |
| Direct pair | 2,272 Mbit/s | 4,509 Mbit/s |
| [UDP loopback](../kcp_udp_sandwich/README.md) | 285 Mbit/s | 1,332 Mbit/s |

The checked-in cases are paced at 300 and 50 Mbit/s respectively. For the
comparison, use temporary copies with the rate limit removed, a 250 ms warmup,
one measured second, one worker and payload verification enabled. Run each
through the namespace speed-test harness. Set both nodes to `kcp-ack-batch`
of 1 or leave both at their defaults, alternating the order between runs.
All measured transfers passed payload verification. These short local runs
isolate the ACK setting and give no estimate of WAN throughput.

A batch of 32 also reduced ACK traffic, but missed fast retransmit on the next
update after loss of the first of 48 segments. The
[paired session cases](../../unittests/tunnels/kcp/session_extra_cases.h)
cover this recovery with the selected default, idle wakeups and bidirectional
queue pressure.
