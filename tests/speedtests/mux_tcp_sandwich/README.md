# Mux tcp sandwich


Exercises the mux tcp sandwich scenario with the topology in this directory.

Configured nodes and onward edges (`next`; listeners/connectors form the OS transport boundaries):

- `speedtest-client`: `SpeedTestClient` → `client-to-mux-client`
- `client-to-mux-client`: `TcpConnector` (terminal or independently bound endpoint)
- `mux-client-listener`: `TcpListener` → `mux-client`
- `mux-client`: `MuxClient` → `mux-client-to-mux-server`
- `mux-client-to-mux-server`: `TcpConnector` (terminal or independently bound endpoint)
- `mux-server-listener`: `TcpListener` → `mux-server`
- `mux-server`: `MuxServer` → `mux-server-to-speedtest-server`
- `mux-server-to-speedtest-server`: `TcpConnector` (terminal or independently bound endpoint)
- `speedtest-server-listener`: `TcpListener` → `speedtest-server`
- `speedtest-server`: `SpeedTestServer` (terminal or independently bound endpoint)

Scenario choices: `speedtest-client.verify-payload=true`, `speedtest-client.mode="tcp"`, `speedtest-client.direction="bidirectional"`, `speedtest-client.duration-ms=2000`, `speedtest-client.warmup-ms=250`, `speedtest-client.connection-count=16`, `speedtest-client.payload-size=32768`, `speedtest-client.json-summary=true`, `speedtest-client.terminate-on-complete=true`, `mux-client.mode="fixed-connections-count"`, `mux-client.per-worker-connections-count=1`, `mux-client.child-buffer-limit=67108864`, `mux-server.child-buffer-limit=67108864`, `speedtest-server.json-summary=true`. These values define the workload/edge case and are not tuning advice.

CTest selections and overrides:

- `waterwall.speedtest_mux_tcp_sandwich` — default runner settings.

Prerequisites: The production build and Linux user/network namespace support. Loopback endpoints live inside the namespace harness.

Success: The serial speed runner requires its original complete client summary, verified transfers, and original exit/report verdict. Reported throughput is diagnostic for this fixed workload and host; it is not a portable performance threshold.

Discover properties with `ctest --test-dir build/linux -C Release -N -V -R '^waterwall\.speedtest_mux_tcp_sandwich$'`. Execute through the [lane wrapper](../../run_test_lane.sh) using the registered lane; privileged/external and speed cases keep their own prerequisites/serialization.

Generated core settings, logs and mutable inputs belong to the private run directory. Failures/skips retain initialized artifacts; `WATERWALL_TEST_KEEP_RUN_DIR=1` also retains success. See the [test workflow](../../README.md).

## Paired Mux measurements

[run.py](run.py) builds a private variant of this fixture or the
[direct pair](../mux_direct_pair/README.md). It requires Linux, Python 3, the
namespace harness and a production binary with both Mux protocols. TCP also
needs `ss`, and nonzero delay needs `tc` with netem. Run one case at a time.
From the repository root, this command checks Credit Mux over TCP in two seconds
of measured time.

```bash
WATERWALL_TEST_KEEP_RUN_DIR=1 bash tests/run_in_network_namespace.sh \
  python3 tests/speedtests/mux_tcp_sandwich/run.py \
  --binary build/linux/Release/Waterwall --flow-control credit --topology tcp \
  --direction download --streams 4 --parent-rx fixed --splice on --smoke
```

The runner uses one worker, one fixed parent, verified 32 KiB SpeedTest
payloads, production receive limits and the client RAM profile. It enables
main-line statistics, disables `misc.tcp-tune` and leaves TX and child-facing
socket settings untouched. `--smoke` uses 250 ms warmup and 2 s measurement.
Without it, warmup is 5 s and measurement defaults to 180 s. Use
`--seconds 10` for a short comparison with that same warmup. Keep timing
identical within each pair. A smoke run only checks correctness.

| Case | Arguments | Receiving parent |
| --- | --- | --- |
| A | `--flow-control reactive --parent-rx fixed` | Mux-chain 16 MiB request |
| B | `--flow-control reactive --parent-rx autotune` | Kernel policy |
| C | `--flow-control credit --parent-rx fixed` | Mux-chain 16 MiB request |
| D | `--flow-control credit --parent-rx autotune` | Kernel policy |
| E | `--flow-control credit --parent-rx autotune --adaptive-window` | Kernel policy |

Both endpoints must select the same protocol. The runner writes each supplied
selector to both nodes. For compatibility checks, `--version 1` and `--version 2`
set `wire-version` for Reactive Mux and Credit Mux respectively. Supplying
both selectors requires them to agree. The registered speed cases omit both
selectors and use the Reactive Mux default.

`autotune` sets `large-recv-buffer` to `false` on
`mux-client-to-mux-server` for `download` and `both`, or on
`mux-server-listener` for `upload`. Confirm that the kernel allows receive
autotuning. Keep host settings fixed and record any host-only limits before
entering the namespace.

```bash
sysctl net.core.rmem_max net.core.wmem_max net.ipv4.tcp_mem
```

For each workload, run three pairs in order A C, C A, A C and then B D,
D B, B D. Compare adaptive growth separately in order D E, E D, D E.
Case E sets `adaptive-window` to `true` on both Credit Mux senders. Case D uses
the fixed window. Hold all remaining inputs and the host constant within each
comparison. The direct topology has no carrier sockets and uses A and C
for its baseline comparison.

- Use `--streams 1` or `--streams 4`, `--direction download`, `upload` or
  `both`, and `--splice on` or `off`. Splice eligibility alone cannot prove
  kernel pipe transfers.
- `--threshold production` uses default output watermarks.
  `--threshold reduced` uses 64 KiB pause and 32 KiB resume on both ends.
  These watermarks govern the Reactive Mux encoded FIFO. Credit Mux validates the tuple
  and holds individual writers as soon as their data needs staging.
- TCP supports `--rtt-ms 0`, `50`, `100` or `200`. The two directional
  filters on port 27001 add half the requested RTT per traversal without a
  rate cap. Read the actual RTT and both socket limits in `ss.log`.
  The namespace exits after each invocation.

A passing run requires exit zero, one successful client summary, each active
stream's peer reports, matching delivered byte totals, positive progress,
verification enabled and zero reported loss, duplicates or verification
errors. The startup logs and periodic statistics from both nodes must
confirm the protocol, wire version, selector source and adaptive setting.
Smoke runs can finish before the first statistics interval. Each Credit Mux
endpoint must also log one credit negotiation. TCP requires
a live socket-memory sample for both ends. Archive `summary.json`, `ss.log`,
the private configuration and logs. The runner reports payload Mbit/s over
the measurement interval. Process CPU per measured GiB includes startup,
warmup and shutdown, and excludes the sampler. Descriptor and resident
peaks are sampled roughly every 250 ms.

Compare C against A and both D and E against B. The evaluation targets are
at least 95% of the matched Reactive Mux median healthy goodput and at most
110% of its CPU seconds/GiB. Compare D and E
for the effect on healthy goodput and stalled queue charge. Use the same
socket policy in the corresponding pressure runs. Report cases where
the window cannot cover the measured feedback delay separately. Keep the
baseline when evidence is inconclusive. Use the
[pressure probe](../../cases/mux_parent_pressure_probe/README.md) for
stalls, sparse echoes, recovery and 2,000-child scale. These healthy-path runs
alone cannot establish stall isolation or justify a socket policy change.
See the [local comparison results](../../cases/mux_parent_pressure_probe/README.md#fixed-and-adaptive-windows)
for the tested path, policy choices and remaining limits.

## Local Reactive Mux and Credit Mux comparison

These are short Linux loopback measurements on an eight-vCPU KVM guest,
with the test and sampler pinned to CPUs 5–7. They describe the tested
workloads. They cannot establish production capacity. Use the runner above
with `--seconds 10`, a five-second warmup and the default production limits.
Each row reports medians of three verified pairs in order Reactive then
Credit, Credit then Reactive, Reactive then Credit. Credit Mux used its
fixed sender window. Each pair kept socket settings identical. The CPU
column includes startup, warmup and shutdown per measured GiB.

| Workload | Splice | Parent RX | Reactive Mbit/s | Credit Mbit/s | Reactive CPU s/GiB | Credit CPU s/GiB |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Local single download | On | Fixed | 6,314 | 6,454 | 1.985 | 1.938 |
| Local single download | Off | Fixed | 5,531 | 5,487 | 2.336 | 2.353 |
| Local four bidirectional streams | On | Fixed | 6,065 | 6,105 | 2.088 | 2.076 |
| Local four bidirectional streams | Off | Fixed | 5,058 | 5,062 | 2.619 | 2.616 |
| 100 ms single download | On | Fixed | 1,327 | 1,281 | 2.098 | 2.259 |
| 100 ms single download | On | Autotuned | 643 | 642 | 2.164 | 2.367 |

All 36 transfers verified. In these samples, Credit Mux stayed within 3.5%
of Reactive Mux goodput, with CPU cost ranging from 2.4% lower to 9.4%
higher. Median sampled peak RSS ranged from 17.8 to 22.1 MiB across these
workloads. The local rates include payload verification and both endpoints
in one process. Splice settings indicate eligibility. These samples do
not establish the number of kernel pipe transfers.

At 100 ms RTT, the fixed RX profile had a 32 MiB effective receive limit.
With autotuning, the receiving connector peaked at 16 MiB. Keep RX policy
separate when attributing differences to Mux. Neither small timing differences
nor these short measurements establish a general performance advantage.

The separate [pressure probe](../../cases/mux_parent_pressure_probe/README.md#read-the-measurements)
used 2,000 children and four active streams with production limits, fixed
RX and splice off. Each protocol ran three healthy and three stalled
seven-second trials. Both downloads stopped reading for five seconds
while uploads and quiet echo children continued.

| Median across trials | Reactive Mux | Credit Mux |
| --- | ---: | ---: |
| Healthy / stalled echo p99 | 136 / 152 ms | 175 / 173 ms |
| Echoes during first stall | 12,003 | 12,024 |
| Slower reader's first verified batch after resume | 18.82 ms | 47.72 ms |
| Peak committed burst on stalled children (S − C) | 41.38 MiB | 51.26 MiB |
| Peak charge for a download child | 30.53 MiB | 30.23 MiB |
| Sampled peak process RSS during stall trials | 172.1 MiB | 169.6 MiB |
| CPU seconds/GiB during stall trials | 0.868 | 1.009 |

All twelve probes verified with healthy sibling progress and no unexpected
closures. Neither sender admitted additional Data during an observed peer
Pause. Credit Mux stayed within its 125.5 MiB negotiated ceiling. Its larger
measured burst and 16.2% higher CPU cost per GiB under stalls illustrate
why the credit bound alone cannot predict lower memory use or better
latency. Reactive Mux missed the healthy p99 plus 10 ms comparison by 6 ms.
Credit Mux met that relative target but had higher absolute p99. Echo
percentiles span each full trial and varied across repetitions.

**Decision** — Keep both protocols, with Reactive Mux as the default.
Evaluate Credit Mux on the intended path when bounding outstanding bytes
is important. These measurements do not justify a socket policy change.
