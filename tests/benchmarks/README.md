# Diagnostic benchmarks

These targets are excluded from ordinary builds and have no CTest performance
threshold. Build the selected target with `cmake --build --preset linux --target
<target> -j8`; binaries are under `build/linux/tests/benchmarks/Release/`.
Run on an idle, comparable host with the same preset, workload and arguments.

| Source/target | Workload and reported metrics |
| --- | --- |
| [bufferstream_optimization_benchmark.c](bufferstream_optimization_benchmark.c) | Fixed coalescing geometries, copy crossover and padding cases; one warmup and seven samples, medians/spread in ns/byte and MiB/s, byte digests, copy counts and retained capacity. CLI selects a suite and labels the source/build context. |
| [device_writer_channel_benchmark.c](device_writer_channel_benchmark.c) | Producer contention with mostly empty and saturated queues, then closed-channel observation; accepts duration in milliseconds (default 1000). Reports throughput and process CPU time with send/refusal disposition counts. |
| [users_benchmark.c](users_benchmark.c) | Pre-generated user corpora at the selected sizes; construction/feed/validation, indexed lookup/copy/mutation, Allowed-IP and adaptive admission/release costs in ns/op. Uses the preset's crypto backend. |
| [wfrand_benchmark.c](wfrand_benchmark.c) | Fixed fast-random/range/percentage and byte-fill loops; one warmup and five timed samples, median ns/op. The source lists the exact operation counts. |
| [streamtopackets_selection_benchmark.c](streamtopackets_selection_benchmark.c) | Full return-line selection across pools of 1/4/16/64, plus four concurrent readers and a writer on a pool of eight; accepts iterations (default two million). Reports selection and contention timing. |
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
