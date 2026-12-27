# Mux parent pressure probe

One worker runs both TCP chains and one fixed carrier on loopback. Each active
producer writes numbered 1 MiB batches continuously, without waiting for a
per-batch acknowledgement. The receiver checks the full body and an ordered
end marker. The first reader stops for five seconds after one second of
traffic. The carrier, a second bulk download and the echo siblings keep
running. Mixed mode also runs two uploads. A subset of the echo clients
reconnects every fourth exchange.

A pass requires all bytes in order, agreement between sent and received
counts, continued progress from each healthy bulk flow and the echo group
during the stall, a verified batch after recovery and matched FlowPause
observations for the stalled CIDs. An echo timeout fails the run. The probe
checks the parent count and verifies each endpoint's protocol, wire version,
selector source and adaptive setting in the startup log and periodic statistics.
A child receive-limit close or parent output refusal fails the test.

## Run the regression

Build `build/linux/Release/Waterwall` first. The Linux namespace wrapper needs
`unshare`, `ip`, `ss`, namespace privileges and Python 3. Run from the repository
root. The four registered stress cases run serially for about seven seconds
each, with splice enabled and disabled. All four use a private namespace even
when `WATERWALL_ENABLE_INTEGRATION_TEST_NETNS=OFF` because the probe can apply
netem to loopback.

```bash
bash tests/run_test_lane.sh stress build/linux Release --no-tests=error \
  -R '^waterwall\.mux_(credit_)?parent_pressure_(no_splice_)?probe$'
```

The runner uses the `client` RAM profile for worker pools. Both Mux nodes
explicitly use 10,000 slots and 512 MiB each for parent receive and write
budgets to accommodate the 2,000-child workload and keep the comparisons
reproducible. The default cases select Reactive Mux implicitly and specify
a 128 MiB child receive budget. Cases with `mux_credit_` in their names select
Credit Mux on both nodes and use a **scaled** 3 MiB child budget to exercise the credit ceiling
at loopback rates. Both set the parent output thresholds to 64/32 KiB.
Reactive Mux applies them to the shared encoded FIFO. Credit Mux validates
them and uses its own staging and credit rules for each CID. Passing a small-budget
case does not establish a high-rate capacity or latency target.

The adjacent `run.py` creates a private configuration copy and invokes the
same namespace and probe runners. Compare a continuous download, a second run
under reverse traffic and an upload stall. For a healthy reference keep the
same options and add `--stalls 0`. The runner applies the same protocol to
both endpoints. Omit both selectors to check the Reactive Mux default.
For compatibility checks, `--version 1` and `--version 2` set `wire-version`
for Reactive Mux and Credit Mux respectively. When using both flags,
`--version` must agree with `--flow-control`.

```bash
probe=tests/cases/mux_parent_pressure_probe/run.py
python3 "$probe" --flow-control reactive --direction download --splice off
python3 "$probe" --flow-control reactive --direction both --splice off
python3 "$probe" --flow-control credit --direction both --splice off --child-limit 3145728
python3 "$probe" --flow-control credit --direction upload --splice on --child-limit 3145728
```

For the negative control use `--flow-control reactive --direction both --splice off --child-limit 3145728`.
Reactive Mux can close a child during warmup or the stall. Verify the close reason
in the retained network log. A different failure provides no evidence of
receive-budget exhaustion.

### Local reproduction

On the development Linux loopback host, seven-second Release runs with splice
disabled and 32 MiB effective parent RX limits did not reproduce a close at
the default receive budget. The maximum measured burst for the stalled CID
on Reactive Mux was 35,392,944 bytes during downloads and 49,285,064 bytes during
mixed traffic. At 3 MiB the mixed Reactive Mux negative control closed all four hot
children during warmup. With the same reduced limit the mixed Credit Mux run
negotiated 2,048,000 bytes per child. Its stalled CID peaked at 1,967,280
bytes. The healthy children completed 73 echoes during the stall and all
6,748,635,136 bulk bytes were verified. These short runs establish the
scaled regression only.

### Fixed and adaptive windows

The [TCP comparison](../../speedtests/mux_tcp_sandwich/README.md#paired-mux-measurements)
used one verified download, one worker, one carrier, splice enabled and
100 ms of added RTT. The Pause and Resume thresholds were 128 MiB and
4 MiB respectively. The receiving parent used Linux
autotuning in all three modes. Each run had a 5-second warmup followed by
180 seconds of measurement. The order was B D E, E D B, B D E. The first
Reactive Mux reference used the existing Release build. All other runs used the same
Release build with adaptive support.

The host was an eight-vCPU Linux 5.15 KVM guest. The process and sampler
shared CPUs 5–7. Both TCP buffer maxima were 16 MiB. The comparison used
the namespace's unchanged TCP triples of 4096, 8388608 and 16777216 bytes
for RX and TX, with `misc.tcp-tune` off. These measurements describe the
local test environment.

The healthy-path gates were at least 95% of reference goodput and at most
110% of reference CPU seconds per GiB. Compare both Credit Mux window policies
with Reactive Mux and each other. For the stall comparison, require at least 20% less
peak committed backlog on the stalled CID and an echo p99 no higher than
the matching healthy run plus 10 ms. Compare medians across the three repetitions.

| Single download | Mbit/s | CPU s/GiB | CPU vs Reactive Mux | Sender RTT (ms) | Peak sender target |
| --- | ---: | ---: | ---: | ---: | ---: |
| B, Reactive Mux | 648.25 | 1.678 | baseline | 100.99 | n/a |
| D, Credit Mux, fixed window | 647.74 | 1.848 | +10.11% | 100.42 | 131,596,288 B |
| E, Credit Mux, adaptive window | 650.08 | 1.843 | +9.80% | 100.47 | 67,108,864 B |

All nine transfers verified, totaling 131,373,629,440 measured bytes. Both
carrier ends were sampled with `ss`. The client receive limit peaked at
16 MiB. The adaptive sender grew from 4 to 64 MiB in every run and spent
about 0.71 seconds blocked on credit per run. Its median goodput was 0.36%
higher than with a fixed window and CPU cost was 0.28% lower. Both changes are small
relative to run variability. The fixed sender narrowly exceeded the CPU
gate against Reactive Mux. The adaptive sender narrowly passed it.

The separate mixed-traffic probe used 12 children, four busy streams,
the same thresholds, an autotuned download receiver and splice off. Run
`run.py --flow-control credit --direction both --parent-rx autotune --threshold production --splice off`
with Python 3. Add `--adaptive-window` for E. In each of D E, E D, D E,
run the same seven-second case first with `--stalls 0` and then with one
five-second download stall. Echo percentiles cover each entire probe.
Peak S − C includes all pauses on the selected CID, including warmup.

| Mixed traffic | Peak S − C | Peak client child charge | Healthy echo p99 | Stall echo p99 | First batch after resume | Verified bulk with stall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| D, Credit Mux, fixed window | 49.38 MiB | 48.06 MiB | 141 ms | 111 ms | 3.78 ms | 6,763 MiB |
| E, Credit Mux, adaptive window | 42.01 MiB | 25.10 MiB | 20 ms | 19 ms | 4.64 ms | 5,945 MiB |

Both modes kept siblings moving, recovered all bytes and admitted zero
Data after peer Pause and before Resume. Adaptive reduced median peak
S − C by 14.9%, short of the 20% target. The peak queue charge covers any
one client child. It measures retained storage separately from S − C.
The short adaptive stall runs also transferred 12.1% fewer aggregate bulk
bytes. Fixed-window healthy echo p99 ranged from 40 to 254 ms. The short
probe and that spread limit conclusions about tail latency.

In a separate adaptive run with 2,000 children and two simultaneous
five-second stalls, siblings completed 12,073 echoes during the first
stall. Both downloads resumed within 23 ms and all 5,553,258,496 bulk
bytes verified. The adaptive 3 MiB regression also passed with splice
enabled and the reduced thresholds.

**Decision** — Keep the adaptive sender available for explicit evaluation.
Defer enabling it by default. Keep Reactive Mux as the default protocol,
the fixed window as the Credit Mux default and existing socket settings. This comparison
does not qualify changes to socket policy or a fleet rollout. Other RTTs
and direct delivery had short integrity checks only. The full workload
matrix, 30-minute churn run and 48-hour soak remain open.

## Read the measurements

The probe starts the stalled streams first so application index zero maps
to CID one. It pairs debug events by worker, parent generation, direction,
CID and pause ordinal. The generation is local to each node. Matching the two
values relies on this single-worker, single-parent topology. Use
`WATERWALL_TEST_KEEP_RUN_DIR=1` to retain the raw logs.

- `peak_s_minus_c` is the maximum sender-committed DATA offset at peer
  FlowPause processing minus the receiver's decoded DATA offset at request.
  `peak_stalled_s_minus_c` restricts the maximum to stalled streams. The
  difference includes in-flight bytes. A negative result fails the probe.
  `later_admissions` sums additional commitments between each observed peer
  Pause and Resume. Credit Mux requires zero.
- `peak_handoff_us` pairs the local pause request and carrier handoff by
  serial number. It excludes downstream socket delivery. Unfinished cycles
  and missing handoffs are reported separately because close or log loss
  can leave unmatched events.
- `pressure stats` captures the maximum logical bytes, retained charge and
  entry count of any one child queue and of the parent FIFO. For Reactive
  Mux the child's charge includes WW delivery records at all receiving
  hops. Check the peak against the configured child ceiling. Each parent
  sample must also fit its receive limit after adding carrier assembly
  to child charge. Peaks can occur at different times. Pending controls count queued control entries on
  Reactive Mux and CIDs awaiting feedback on Credit Mux. A control can close
  Reactive Data admission with no held child. During release a child can
  still be waiting after admission reopens. Staging peaks cover all CIDs on the
  parent. Credit-blocked time sums the duration across blocked CIDs, so
  concurrent waits can exceed elapsed time.
- `ss -tinm` samples both ends of port 26881 roughly every 250 ms. Values
  include receive memory, the effective receive limit, unread and unsent
  bytes. These sampled maxima can miss shorter peaks. Compare them with
  both parent queues, per-child delivery, recovery time, echo p50/p99, CPU
  seconds per GiB, RSS and descriptor counts. CPU includes startup and
  diagnostics. It excludes the Python traffic driver.

## Longer comparisons

Use `--threshold production` to omit both threshold overrides. With the
runner's `client` profile, Reactive Mux defaults to 4 MiB for Pause and
2 MiB for Resume. The explicit 512 MiB hard limit stays in place. Use
`--parent-rx autotune` to change only the receiving parent socket to
`"large-recv-buffer": false`. In mixed and download mode this is the client's
carrier connector. In upload mode it is the server's carrier listener.
The fixed profile requests the normal 16 MiB. The probe runner keeps Linux's
default `misc.tcp-tune` policy in the isolated namespace. Compare the recorded
TCP sysctls and effective socket limits across paired runs. Keep other
adapter settings, workers, splice mode, child limit and batch size constant.

- For the fixed and adaptive Credit Mux comparison, use
  `--flow-control credit --parent-rx autotune --seconds 180` for case D. Add
  `--adaptive-window` for case E to enable adaptive sending at both endpoints.
  Both negotiation logs must confirm `adaptive-window=yes` in E.
  Run D E, E D, D E. Keep the production child budget so the negotiated
  `tx-child` exceeds the 4 MiB initial working window. The scaled 3 MiB
  receive budget caps both policies at the same window and cannot show
  growth. Compare peak queue charge, recovery time and echo latency alongside
  the healthy throughput measurements.
- Set `--children 2000 --hot 4 --seconds 1800` for sparse echoes with churn.
  Check memory and FD headroom before starting. The first echo repeats every
  200 ms, while other quiet children use up to ten seconds between requests.
- Use `--stalls 2` for two simultaneous blocked readers. Set
  `MUX_PRESSURE_BATCH` to override the batch size in bytes.
- `MUX_PRESSURE_NETEM=true` applies a 40 ms delay per traversal and
  100 Mbit/s to carrier traffic only. This requires `tc` and netem. If the
  path cannot fill the child socket during the stall the pressure test
  cannot establish isolation.
- Freeze the comparisons before measurement. Use three paired 180-second
  runs in alternating order and separate the socket and wire changes.
  The [TCP comparison](../../speedtests/mux_tcp_sandwich/README.md) provides
  the steady-state throughput and RTT profiles. Do not mix the two runners'
  CPU or socket-policy samples.
- For each requested 48-hour soak, set `--seconds 172800` and provide an
  external log and disk budget. The short regression runner does not rotate
  evidence archives. A shorter run is no substitute for soak coverage.
