# Diagnostic benchmarks

These targets are excluded from ordinary builds and have no CTest performance
threshold. Build the selected target with `cmake --build --preset linux --target
<target> -j8`; binaries are under `build/linux/tests/benchmarks/Release/`.
Run on an idle, comparable host with the same preset, workload and arguments.

| Source/target | Workload and reported metrics |
| --- | --- |
| [bufferstream_optimization_benchmark.c](bufferstream_optimization_benchmark.c) | Fixed coalescing geometries, copy crossover and padding cases; one warmup and seven samples, medians/spread in ns/byte and MiB/s, byte digests, copy counts and retained capacity. CLI selects a suite and labels the source/build context. |
| [device_writer_channel_benchmark.c](device_writer_channel_benchmark.c) | Producer contention with mostly empty and saturated queues, then closed-channel observation; accepts duration in milliseconds (default 1000). Reports throughput and process CPU time with send/refusal disposition counts. |
| [Authentication scale experiment](authentication/README.md) | Twenty real locations, 20,000 synthetic accounts, overlapping and concentrated traffic, management API verification and paired raw/Brotli runs. |
| [users_benchmark.c](users_benchmark.c) | Pre-generated user corpora at the selected sizes; construction/feed/validation, indexed lookup/copy/mutation, Allowed-IP and adaptive admission/release costs in ns/op. Uses the preset's crypto backend. |
| [wfrand_benchmark.c](wfrand_benchmark.c) | Fixed fast-random/range/percentage and byte-fill loops; one warmup and five timed samples, median ns/op. The source lists the exact operation counts. |
| [streamtopackets_selection_benchmark.c](streamtopackets_selection_benchmark.c) | Round-robin authorization and return-line selection across pools of 1/4/16/64, plus four readers and a writer toggling Pause on a pool of eight. Accepts iterations (default two million). Reports timings, winner checksum and contention. |
| [wireguard_queue_benchmark.c](wireguard_queue_benchmark.c) | Steady 64 B and 1200 B `WireGuardClient` transfers plus paused `byte_pressure` (48 x 32 KiB) and `count_control` (160 x 4 KiB) bursts; accepts `[steady_ms] [warmup_ms] [cycles]`. Reports verified MiB/s throughput, drop/refusal/integrity counters, peak FIFO and dispatch occupancy, FIFO admission-to-dequeue delay, and resume-to-delivery drain latency. |
| [tcp_relay.go](tcp_relay.go) | Standalone Go TCP relay for throughput comparisons. `io.Copy` may use splice; this is not a guaranteed userspace-copy baseline. Its header gives the build/listen/target invocation. |

The C source headers describe fixture ownership and CLI details. Timings describe
these workloads and their compiler/backend/host context; they do not establish
application throughput, security, or a portable speedup. Keep source workloads,
sample counts and correctness checks unchanged when comparing results. Generated
reports belong outside the source tree. See [Developer Guide Part 6](https://github.com/radkesvat/WaterWall-Docs/blob/main/docs/05-devguides/part6-build-test-review.mdx)
for validation and performance-decision policy.

## Test harness measurements

Two local Linux checks used five alternating pairs and required at least a 20%
reduction in median wall time with the same results. These timings apply only
to the measured setup and execution steps.

| Change | Baseline | Candidate | Decision |
| --- | ---: | ---: | --- |
| Prepare and clean a private GNS service-close directory from the tracked test layout | 707 ms | 32 ms | **Keep** batched linking. Both layouts had the same 341 symlinks, private inputs and failure retention. |
| Run eight warm Release fixtures after building their targets | 2.06 s | 0.27 s | **Keep** skipping redundant builds in the prebuilt Linux CI tree. All eight passed in every run. |

The Release selection was base64, atomic u32, checksum, log rate limiting, HTTP
settings, DomainResolver configuration, API JSON threads and the API dispatcher.
The comparison kept the per-tree lock and serial execution. Developer runs
still build missing or stale targets.

The DNS configuration and HTTP client and server close-drain checks ran
serially against the same Release binary in three alternating pairs. Each
script used a private network namespace. The median for all three scripts
fell from 10.06 s to 4.30 s as launches fell from 446 to 184. **Keep** the
split. All six groups passed, and the shared parser tables passed in native
Debug and Release. The timings cover only the process checks.

For private loopback ports, three alternating pairs compared the same six
Release cases per family with three CTest jobs and the same 20% threshold.
Each run used a separate network namespace per case. Only the family port
lock changed.

| Selection | With lock | Without lock | Decision |
| --- | ---: | ---: | --- |
| DNS transport, omitted, native, direct, direct6, chain and chain-sniff | 18.43 s | 6.52 s | **Keep** |
| Framed TCP, constant, port and v1 with splice on and off | 1.106 s | 0.447 s | **Keep** |
| HTTP proxy client, connect, fixed and chunked with splice on and off | 1.552 s | 0.607 s | **Keep** |

All samples passed. The full 128 affected cases passed together at three
jobs. Host mode retains these locks. The shared pipe-page limit still applies.

## Line field order

**Keep** the grouped layout for readability. Dispatch fields and both
masks occupy the first 128 bytes of `line_t` on Linux x64. Both headers
were 448 bytes. With 65,536 lines, the reorder won six of seven pairs
and reduced median thread CPU time by 3.8%. This fell short of the 5%
performance target, which was waived for this cleanup. The comparison
also required five pair wins and allowed each smaller workload to slow
by at most 3% or 2 ns, whichever was greater.

| Median CPU time per inline Payload | Previous order | Grouped order |
| --- | ---: | ---: |
| 65,536 lines | 194.71 ns | 187.32 ns |
| 4,096 lines | 97.80 ns | 97.75 ns |
| 1 line | 80.55 ns | 79.72 ns |

The comparison used the `tunnel_dispatch_test` fixture on one pinned CPU
(Ryzen 9 7900X, GCC 11.4, native Release). After one warmup per layout,
seven pairs alternated run order. Each sample sent 1,048,576 one-byte
pooled payloads per size through five tunnels, alternating directions
over a fixed shuffle of initialized lines. Destination, payload sequence and
pool balance checks passed. Timings exclude setup, teardown and socket I/O.

## Posted event queues

**Revert/defer** the STC queue for `custom_events` and `control_events`.
Keep `QUEUE_DECL` for these queues. A local comparison used the same
`wevent_t` records, one uncontended lock per post and one per drain of
up to 32 events. Each variant ran a warmup and seven alternating paired
samples on one pinned Linux x64 CPU (Ryzen 9 7900X, GCC 11.4, Release).
Each sample checked event IDs and data pointers in FIFO order for at
least 524,288 events per depth.

| Median thread CPU time per event posted and drained | QUEUE_DECL | STC |
| --- | ---: | ---: |
| Drain 32 and replace 32 at depths 64, 80, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072 | 18.39 ns | 19.11 ns |
| Fill and drain 1, 2, 4, 8, 16 events | 13.53 ns | 19.31 ns |
| Fill and drain 32, 80, 256, 1000, 2000, 8000 events | 13.51 ns | 19.40 ns |

STC missed the 10% reduction target for sustained backlog. Both controls
exceeded the allowed increase of 1 ns or 10%, whichever was greater.
The comparison used warmed storage and excluded wake system calls,
callback execution and thread contention.

## TCP socket write queue

**Keep** the STC deque of `wio_write_t` entries. On a pinned Linux x64
CPU (Ryzen 9 7900X, GCC 11.4, Release), seven alternating pairs after
one warmup compared it with `QUEUE_DECL`. Each sample checked buffer
identity, original charge and FIFO order over at least 524,288 entries
per depth. Times are median thread CPU nanoseconds per push and pop
with storage already allocated. Socket I/O and callbacks were excluded.

| Workload | QUEUE_DECL | STC |
| --- | ---: | ---: |
| Replace each completed write at depths 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96 | 4.17 | 0.99 |
| Replace each completed write at depths 1, 2, 3 | 2.05 | 1.11 |
| Fill and drain at all those depths | 1.18 | 1.15 |

The 76% reduction in the first workload cleared the 15% target. Both
controls stayed within the 1 ns regression allowance. The ring keeps one
slot empty, so at power-of-two depths starting at four it can reserve
twice as many slots. Direct writes still require no queue allocation.

## Carrier indexes and queued records

These are local Release comparisons against `6f7f6bd03` on a Linux x64
guest (Ryzen 9 7900X, GCC 11.4). Each candidate ran separately on one
pinned CPU with alternating order. The registry used the production preset.
Other comparisons used temporary drivers built from the native fixtures.
The table gives median nanoseconds per operation in the listed order.
The workloads isolate queue or lookup costs and exclude network throughput.

| Decision and workload | Baseline | Candidate |
| --- | ---: | ---: |
| **Keep** IPv4 input ring, admit and consume 1 / 16 reads | 47.76 / 59.56 | 47.39 / 49.43 |
| **Keep** shared packet-affinity record reuse, local / one remote / three remote destinations | 85.10 / 90.95 / 119.29 | 82.79 / 90.39 / 117.45 |
| **Defer** per-destination STC deques for the same affinity paths | 85.10 / 90.95 / 119.29 | 88.45 / 102.31 / 125.59 |
| **Keep** StreamToPackets ID lookup, 1 / 4 / 16 / 64 carriers | 6.59 / 6.65 / 8.70 / 24.13 | 6.55 / 8.25 / 8.26 / 8.15 |
| **Keep** vector selection with precomputed line keys, same pools | 9.44 / 25.94 / 61.08 / 171.64 | 9.34 / 21.25 / 48.84 / 132.56 |
| **Keep** Credit Mux tail, schedule and cancel equal deadlines for 1 / 16 / 256 parents | 54.89 / 11.24 / 214.52 | 55.29 / 7.04 / 4.76 |
| **Keep** TLS shaping rings, immediate client 8 / delayed server 8 / delayed server 1,024 records | 33.77 / 48.47 / 45.62 | 26.03 / 36.92 / 31.05 |
| **Keep** inline first UDP datagram plus ring, hold and pop 1 / 2 / 16 datagrams | 45.73 / 44.03 / 41.62 | 43.71 / 43.44 / 42.86 |
| **Keep** WireGuardServer inner output, offer and drain 2 / 64 / 256 packets | 707.86 / 122.21 / 121.98 | 717.28 / 120.59 / 119.80 |
| **Keep** WireGuardServer ingress replies, same depths | 735.21 / 171.68 / 173.48 | 739.83 / 172.11 / 171.57 |
| **Defer** traffic shaper route ring, 1 / 128 packets and 8 stream buffers | 299.93 / 171.83 / 150.54 | 306.49 / 183.61 / 153.13 |
| **Keep** PipeTunnel route ring, park and pop 1 / 16 datagrams | 48.37 / 45.60 | 42.20 / 42.61 |

- Seven pairs measured thread CPU time for IPv4, UDP and PipeTunnel over
  1,048,576 reads per size after 1,000 warm-up bursts. Inputs were 64 bytes
  with numeric routes, including one empty datagram in each PipeTunnel burst
  of 16. The PipeTunnel comparison excluded worker messaging and dispatch.
  IPv4 and PipeTunnel won every burst pair. UDP won every singleton pair
  but lost 3% at depth 16, within the 5% control allowance.
- Seven pairs used 262,144 Credit Mux schedule/cancel operations per size.
  At 256 parents, increasing deadlines fell from 254 to 46 ns. Mixed and
  decreasing deadlines remained within the control allowance. The tail
  keeps constant-time cancellation without a second scheduling index.
- Five pairs timed one million registry calls per size. Winner checksums
  matched. Both operations won all pairs at 16 and 64 carriers. Four-carrier
  lookup cost 1.60 ns more, within the 2 ns allowance. A separate two-second
  contention check verified progress for both readers and the writer.
- Five pairs timed 131,072 deferred WireGuardServer packets per case.
  Offers improved in three of four 64/256-packet cases. Full offer and drain
  times stayed within the 5% allowance, including shallow queues.
- Six rounds measured elapsed time for packet affinity, TLS and the shaper.
  Affinity rotated all six variant orders over 2,048 bursts of 512 local,
  512 remote or 510 distributed packets, with four logical workers on one
  thread. The median paired geometric mean fell 2.1% with reuse and rose
  7.1% with deques. TLS used 524,288 synthetic 256-byte records per case
  and fell 26.2% across the three paths. The shaper used 262,144 records
  per case and rose 3.6% across its two packet paths.

## WireGuardClient queue budget measurements

Three alternating pairs (`A/B`, `B/A`, `A/B`, fresh process per sample)
compared `WireGuardClient`'s `kClientPendingMaxBytes` baseline **A** (`1 MiB`,
`1,048,576` B) against candidate **B** (`2 MiB`, `2,097,152` B) with fixed
`kClientPendingMaxPackets = 128`, `mtu = 1380`, dispatch limits `512` msgs /
`8 MiB`, `steady_ms = 10000`, `warmup_ms = 2000`, and `cycles = 20`.
Host/build context: Linux `5.15.0-204-generic` `x86_64` (`AMD Ryzen 9 7900X`),
GCC `11.4.0`, `linux` Release preset with IPO. Measured buffer charges:
`buf_charge = 32,864` B (`batch_charge = 1,577,472` B per 48-packet cycle) for
`byte_pressure` and `buf_charge = 4,192` B (`batch_charge = 670,720` B per
160-packet cycle) for `count_control`.

| Workload | Verified bytes A -> B (pairs / median) | MiB/s A -> B (pairs) | Drops A -> B | p95 FIFO delay A -> B | Max Resume drain A -> B | Peak FIFO A -> B | Decision and reason |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Steady, 64 bytes | `413,659,136 -> 413,100,032`, `415,798,272 -> 404,889,600`, `412,022,784 -> 415,965,184` (`-0.14%`) | `39.45 -> 39.40`, `39.65 -> 38.61`, `39.29 -> 39.67` (`-0.13%`) | `0 -> 0` | `N/A` | `N/A` | `0 -> 0` B (`0 -> 0` pkts) | No queuing; `0` missing/dup/ooo/corrupt. |
| Steady, 1200 bytes | `4,684,492,800 -> 4,655,328,000`, `4,665,100,800 -> 4,680,422,400`, `4,705,670,400 -> 4,726,579,200` (`+0.33%`) | `446.75 -> 443.97`, `444.90 -> 446.36`, `448.77 -> 450.76` (`+0.33%`) | `0 -> 0` | `N/A` | `N/A` | `0 -> 0` B (`0 -> 0` pkts) | Within noise (`+0.33%` median); `0` missing/dup/ooo/corrupt. |
| Byte pressure | `744,000 -> 1,152,000` in all 3 pairs (`+54.84%`) | `1.75 -> 2.71`, `1.75 -> 2.71`, `1.75 -> 2.70` | `340 -> 0` in all 3 pairs | `20.292 -> 20.315`, `20.266 -> 20.316`, `20.254 -> 20.344` ms (`+0.050` ms) | `0.180 -> 0.185`, `0.140 -> 0.209`, `0.121 -> 0.222` ms (`+0.069` ms) | `1,018,784 -> 1,577,472` B (`31 -> 48` pkts) | Cleared synthetic `32 KiB` drops (`0` timeouts), `+1 MiB`/node ceiling (`+N MiB` for `N` nodes). |
| Count control | `3,072,000 -> 3,072,000` in all 3 pairs (`0.00%`) | `7.16 -> 7.15`, `7.17 -> 7.16`, `7.15 -> 7.17` | `640 -> 640` in all 3 pairs | `20.408 -> 20.446`, `20.434 -> 20.446`, `20.453 -> 20.418` ms (`+0.012` ms) | `0.389 -> 0.414`, `0.389 -> 0.412`, `0.456 -> 0.365` ms (`+0.023` ms) | `536,576 -> 536,576` B (`128 -> 128` pkts) | `128`-packet entry cap binds before `1 MiB` on `4 KiB` small buffers. |

**Decision: Revert/defer** to the `1 MiB` baseline (`1024U * 1024U`). Raising
the default to `2 MiB` passes all benchmark gates on synthetic `32 KiB`
allocations (`+54.84%` verified bytes, `340 -> 0` drops, `+0.050 ms` median p95
FIFO delay, `+0.069 ms` median max Resume drain), but ordinary MTU-sized
inner allocations (`<= 4 KiB` small or detached buffers) saturate the
`128`-packet limit first (`524 KiB`, or `536,576 bytes`), and there is no deployment evidence of
`> 8 KiB` average per-packet allocations saturating `1 MiB` to justify raising
worst-case retained memory by `1 MiB` per `WireGuardClient` node (`N MiB`
total across `N` client nodes).
