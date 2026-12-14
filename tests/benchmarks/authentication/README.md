# Authentication scale experiment

See the [measured results and decision](RESULTS.md).

This is an opt-in Linux diagnostic. Run it on an idle host. It starts real
Waterwall processes inside the [test namespace](../../run_in_network_namespace.sh),
using the [standalone reader and relay](../../cases/authentication_two_locations/).
It needs Python 3.10+, taskset, libbrotlidec.so.1 for the independent monitor,
at least 32,768 file descriptors, 8 logical
CPUs and at least 12 GiB free RAM.

```bash
cmake --preset linux
cmake --build --preset linux --config Release --target Waterwall authentication_brotli_screen -j8
bash tests/run_in_network_namespace.sh python3 -B tests/benchmarks/authentication/run.py build/linux
```

Append `--check` for a short functional rehearsal. Only the full invocation
collects decision evidence. The driver announces private artifact directories
under the selected build tree. Keep the aggregate results. Successful per-run
databases and logs are discarded unless `WATERWALL_TEST_KEEP_RUN_DIR=1`.
All accounts and authentication inputs are deterministic fixtures.

## Measurement sheet frozen before sampling

The host is HLS1, KVM, Ryzen 9 7900X, Linux 5.15.0-204, eight vCPUs, 31.3 GiB
RAM, ext4 on /dev/sda1, GCC 11.4.0, linux Release with IPO and -O3 -DNDEBUG.
Both builds use the same executable. The server has two workers on CPUs 0–1.
Each of 20 locations has one worker, distributed over CPUs 2–4. CPU 5 hosts
the relays, CPU 6 the management reader and CPU 7 the traffic driver and sink.
Waterwall uses the minimal RAM profile with splice and TCP tuning disabled.
Set a 12 GiB aggregate peak RSS ceiling across the server and 20 locations
and a 2 GiB ceiling per Waterwall process. Keep a minimum of 5 GiB free disk.

Each fresh database has 20,000 deterministic accounts, pre-existing usage,
several credential formats, different limits, disabled, expired and exhausted
accounts. Every client has its own journal. No public addressing, DNS,
external services or previous production data are required. The server saves
its primary every 600 s and on shutdown. This isolates WAL costs within
each timed interval. No compression is applied to control or data traffic
outside the authentication protocol. TLS is outside this workload.

Run **five pairs** once in order, raw/Brotli, Brotli/raw, raw/Brotli,
Brotli/raw, raw/Brotli. The candidate uses quality 4, window bits 18 and
a 1,024-byte cutoff. Cold images complete before a 30 s warm-up and **180 s**
of steady observation per run. Each site measures and reports every 500 ms.
Each active connection uploads 64 bytes per tick and the sink responds with
32 bytes. Burst ticks send eight times as much. All multipliers equal one.
The schedule is indexed by monotonic half-second ticks, without random input.

| Seconds | Active identities and events | Added control RTT |
| --- | --- | --- |
| Warm-up | Establish 2,000 authenticated SOCKS5 connections, exercise traffic | 0 ms |
| 0–10 | All 2,000 connected and idle | 0 ms |
| 10–40 | Typical, 100 identities per location | 0 ms |
| 40–50 | Establish another 6,000 connections | 20 ms |
| 50–90 | Peak, 400 identities per location | 20 ms |
| 90–110 | Peak, 400 identities per location | 100 ms |
| 110–120 | Add duplicate connections for 4,275 identities at location zero | 100 ms |
| 120–140 | Overlap and skew, 8,000 unique active, 4,675 at location zero | 100 ms |
| 140–150 | Close and reopen all control connections, keep forwarding | 20 ms |
| 150–170 | Burst every fifth second and edit a profile on a live account | 20 ms |
| 170–180 | Close data connections, observe drain, verify all balances | 0 ms |

Links are private uncapped loopback TCP with no injected jitter or random loss.
The proxy queues complete envelopes independently with half-RTT per direction.
Capture report and sample spacing at the sender-facing socket before delay.
Measure actual relay transit separately. Time from forward to returned ACK
includes server scheduling, lock acquisition and commit. The relay cannot
separate those three components. Its end-to-end ACK observation includes
both simulated transits. Record server and aggregate edge process CPU,
RSS, peak RSS, per-stage wire bytes including headers, attempts, raw
fallbacks, cold image counts, retained-history resumes, feed poll timings,
visibility of an edit, pages and sample ages. Report median, p95 and p99
using nearest ranks. Assess the 20 ms and 100 ms peak stages independently.
Sample spacing during steady peak is a proxy for producer scheduling delay.
It includes serialization and socket delivery. Additionally compare the
producer's own monotonic `elapsed` intervals from first-part live frames
to separate timer progress from transit. These include client lock wait
until the measurement boundary. Report any unavailable internal metrics.

For the diagnostic Brotli screen, take the first eight eligible message
bodies per class and stage at location zero in the first raw run. Use the
build's vendored library. Measure thread CPU of encoding and decoding
separately, verify each decoded body and count the four-byte expansion
length. Evaluate quality 1–6 at window 18 and cutoff 1,024 first. The fixed
shortlist is quality 2 and 4 at window 16 and 18 and cutoff 512, 1,024
and 4,096. Rank by encoded bytes among cases with p99 encode plus decode
under 10 ms, breaking ties within 1% in favor of less CPU. This is diagnostic.
The production-pair candidate stays fixed regardless of this screen.

### Decision rules

- Every location progresses. No lost or duplicate charges by account and
  direction, no extra images on edits or retained-history reconnects, and
  no undrained backlog. Missing reader history and unexpected admission or
  session failures are failures. Respect both memory ceilings.
- Require p99 report and live start spacing at most 550 ms in each healthy
  peak stage. Record process CPU and data transfer by stage independently.
- Require at least 30% fewer total authentication-link bytes over the
  180 s window, at most 15% relative additional aggregate Waterwall CPU,
  and at most 10 ms additional p99 scheduling delay. Use median paired
  differences or ratios over the five pairs. Report cold savings separately.
- A missed gate means **revert/defer**. An unsuitable host, incomplete pairs
  or unavailable evidence for a required gate means **inconclusive on this
  host**. Only complete passing evidence permits **keep**. Do not select
  another sample count, workload or quality after observing measurements.

See the [optimization policy](https://github.com/radkesvat/WaterWall-Docs/blob/main/docs/05-devguides/validation/optimization.mdx).
