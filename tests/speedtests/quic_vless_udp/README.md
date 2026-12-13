# VLESS over raw QUIC over UDP

Exercises the exact application chains:

```text
SpeedTestClient -> VlessClient -> QuicClient -> UdpConnector
UdpListener -> QuicServer -> VlessServer -> SpeedTestServer
```

The frozen functional throughput workload has one worker, two concurrent normal
lines, verified bidirectional stream data, 65,536-byte DATA bodies, 250 ms warmup
and one 3,000 ms measured interval. It uses the default `h3` ALPN, BBRv2,
a 4 MiB receive window and an 8 MiB budget per backlog.
The local certificate and replacement trust root are
copied from `../_shared`; no public service or DNS is involved. This is a raw
private application stream, not HTTP/3. These choices define this workload and
are not performance tuning advice.

`waterwall.quic_speedtest_vless_udp` runs serially under the namespace harness.
It requires exit 0, one complete successful aggregate client JSON summary, both
lines, positive sent/received byte counts, payload verification, and zero failed
streams, lost packets or validation errors. It prints upload/download Mbit/s as
the aggregate measured bytes times eight divided by three seconds. There is no
portable minimum throughput or performance comparison gate.

```bash
WATERWALL_TEST_KEEP_RUN_DIR=1 ctest --test-dir build/linux -C Release -V \
  -R '^waterwall\.quic_speedtest_vless_udp$'
```

The retained private directory contains generated settings, complete runtime
logs and `throughput.json`. Failure retains artifacts automatically; success
requires the environment override above. The ordinary speed runner can also use
this directory, but the Python integration driver additionally checks the
aggregate report and prints the calculated rates.

## Focused tuning comparison

Use these results as a local comparison on one Linux x86-64 VM. Each
throughput sample used the verified workload above in a fresh loopback
namespace. The rates below are medians of the sum of upload and download
Mbit/s per run. A single worker handles both directions. Check each direction
as well, since the split can change even when their sum stays steady.

- **Keep the shared client trust store.** A separate Release engine check
  timed 200 client starts per preloaded config after 10 warmups. Each start
  included creation, first flight, event consumption and teardown. Across
  five alternating pairs, median CPU time fell from 1,876 to 70 µs with the
  bundled roots and from 77 to 70 µs with the fixture root. This exceeded
  the 20% bundled-root target with five paired wins. A complete handshake
  also includes peer verification and network delay.
- **Defer the extra output path.** Copying straight from a staged event
  into the pooled output when both allocations fit improved combined
  throughput from 1,088 to 1,110 Mbit/s over five alternating pairs.
  The 2.0% gain missed the 5% threshold. Keep the single implementation
  that releases staging before checking out the next buffer.

### Window and congestion control experiments

The following settings applied to both peers. Each cell represents three
runs, ordered forward, reverse, then forward across the rows. The delayed
paths used 50 ms one-way delay on loopback with a 16,384-packet queue.
The last column adds 0.1% random packet loss for a sensitivity check.
The CUBIC rows used a separate sender configuration.

| Algorithm | Window / backlog | Loopback | 100 ms RTT | 100 ms RTT with loss |
| --- | --- | ---: | ---: | ---: |
| CUBIC | 1 MiB / 2 MiB | 1,085 | 160 | — |
| CUBIC | 4 MiB / 8 MiB | 1,119 | 427 | 203 |
| BBRv2 | 4 MiB / 8 MiB | 1,130 | 554 | 460 |

**Inconclusive on this host.** The 4 MiB CUBIC runs at 100 ms ranged from
386 to 600 Mbit/s. Their range divided by the median was 50%, above the
25% limit for either side of a comparison. That affects both the window
and BBRv2 comparisons. The larger window also reduced median loopback
upload by 24% despite a higher combined rate. The loss samples alone
cannot establish a winner.

**Defer the larger congestion window cap.** At 8 MiB / 16 MiB and 100 ms
RTT, two of three runs with the original 2,000 MSS cap and one of three
with a 4,096 MSS cap reported zero measured upload bytes. The fixture
rejected these runs. A success flag alone cannot establish a valid rate.
Warmup bytes are excluded and a sender can stay paused past the measured
interval. The logs do not establish why the measured counts were zero.
