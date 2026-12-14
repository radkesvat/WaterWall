# Authentication scale results

**Benchmark verdict — revert/defer.** The [frozen experiment](README.md) completed
all five alternating pairs on 13 December 2026. Quality 4, window bits 18 and
a 1,024-byte cutoff saved **93.045%** of producer bytes with **5.888%** more
aggregate Waterwall CPU, using medians of paired changes. Both passed their
gates. Peak cadence and the 10 ms limit on additional p99 scheduling delay
failed. The raw configuration also missed
the 550 ms cadence gate, so production capacity at that deadline remains
unproven. The [current default](../../../tunnels/AuthenticationServer/description.md#producer-compression)
is a separate product decision. Both benchmark variants set their codec explicitly.

Each run used a fresh database and the same Linux Release executable, built
with GCC 11.4, `-O3 -DNDEBUG -flto=auto -march=haswell` and Brotli 1.0.9
using portable loads. The [measurement sheet](README.md#measurement-sheet-frozen-before-sampling)
defines host, CPU allocation, workload, thresholds, order and reproduction.
The 180 s accounting window excludes cold startup and 30 s warm-up.

## Correctness and recovery

All ten runs reconciled all 20,000 accounts against the independent SOCKS5
driver and sink. Including warm-up, each transferred **174,796,800 upload
bytes** and **87,398,400 download bytes** over 12,275 streams. Every site
rejected disabled, expired and exhausted fixtures. Every site progressed
through both healthy peak stages. All 200 forced reconnects resumed from
history. No extra image arrived after initial installation, including after
the profile edit. The reader observed every edit and reported zero history
gaps. The largest sum of process peak RSS values was 2,443.5 MiB. The
largest individual process peaked at 176.7 MiB. Both passed their ceilings.

The raw reader observed 2,062 healthy, 13 partial, 20 missing and 3 stale
polls. The Brotli reader observed 2,071 healthy, 11 partial, 20 missing and
1 stale. Counts include startup, the forced disconnects and drain. A poll
is one complete public read regardless of page count.

## Gate observations

P99 values in this table are milliseconds between successive complete frames
at the sender-facing socket. Each peak entry shows **usage / live**.
Link totals are decimal MB including producer headers. CPU is summed process
time in seconds over the server and 20 locations.

| Run | Codec | MB | CPU s | 20 ms RTT | 100 ms RTT |
| ---: | --- | ---: | ---: | ---: | ---: |
| 1 | Raw | 400.05 | 104.52 | 515.3 / 503.4 | 900.3 / 1500.6 |
| 2 | Brotli | 27.54 | 107.42 | 524.7 / 503.6 | 510.8 / 503.8 |
| 3 | Brotli | 28.16 | 106.73 | 629.8 / 591.3 | 512.7 / 504.6 |
| 4 | Raw | 400.72 | 100.67 | 512.3 / 504.2 | 513.2 / 504.5 |
| 5 | Raw | 398.60 | 104.90 | 751.2 / 1499.5 | 511.5 / 503.7 |
| 6 | Brotli | 27.72 | 107.77 | 512.5 / 504.7 | 1000.1 / 1499.9 |
| 7 | Brotli | 27.11 | 106.80 | 713.8 / 1499.6 | 512.4 / 503.8 |
| 8 | Raw | 401.89 | 100.86 | 511.1 / 504.1 | 512.1 / 503.8 |
| 9 | Raw | 400.84 | 100.67 | 550.2 / 504.4 | 512.4 / 504.8 |
| 10 | Brotli | 27.88 | 106.91 | 515.0 / 504.5 | 512.7 / 505.7 |

For each pair the larger of the two peak-stage p99 live-spacing differences
was +0.146, +87.092, +996.268, +995.473 and +0.975 ms. Their median was
**+87.092 ms**. The corresponding change in the client's own reported
monotonic measurement intervals was **+1 ms**. The latter covers only
sent observations. Missed windows, local serialization, I/O scheduling
and relay delays can affect the external spacing statistic. These observations
cannot establish the cause of the long intervals. The traffic generator's
worst run-level p99 wakeup drift was 53.4 ms.

## Resource use and timing

The following tables give the median of each statistic over five runs per
mode. CPU percentages use one vCPU as 100%. The location column sums all
20 processes. RSS sums all Waterwall processes at stage end. Pages count
the management reader's completed responses during the stage.

| Load | Codec | Server CPU | Location CPU | RSS MiB | Link MB/s | Pages |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Connected idle | Raw | 0.6% | 1.2% | 2249.5 | 0.117 | 34 |
| Connected idle | Brotli | 0.6% | 1.8% | 2135.7 | 0.017 | 34 |
| Typical, local | Raw | 3.3% | 19.1% | 2243.2 | 0.673 | 474 |
| Typical, local | Brotli | 3.8% | 17.8% | 2131.4 | 0.063 | 473 |
| Peak, 20 ms | Raw | 10.7% | 63.6% | 2149.1 | 2.682 | 2537 |
| Peak, 20 ms | Brotli | 11.4% | 65.6% | 2332.5 | 0.188 | 2534 |
| Peak, 100 ms | Raw | 9.9% | 61.4% | 2148.5 | 2.678 | 1268 |
| Peak, 100 ms | Brotli | 11.6% | 64.3% | 2281.4 | 0.184 | 1276 |
| Skew, 100 ms | Raw | 12.3% | 83.4% | 2175.1 | 4.104 | 1253 |
| Skew, 100 ms | Brotli | 13.5% | 84.7% | 2312.7 | 0.267 | 1253 |

Each entry below gives p50 / p95 / p99 in milliseconds. One-way transit
measures the relay delay, including the configured half-RTT. Service covers
forwarding a usage message to receiving its ACK from the server. ACK includes
both simulated transits. Poll includes all pages and reader validation.
Age adds the whole poll time to the reported capture age, a conservative
estimate. Different polling phases can change age by a full interval.

| Load | Codec | One-way transit | Service | ACK | Poll | Age |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Typical | Raw | 0.04 / 0.09 / 0.17 | 1.8 / 8.9 / 15.6 | 1.9 / 9.2 / 15.7 | 37 / 64 / 84 | 416 / 437 / 560 |
| Typical | Brotli | 0.05 / 0.12 / 0.23 | 1.8 / 3.2 / 13.3 | 1.9 / 3.2 / 13.3 | 38 / 61 / 74 | 181 / 206 / 414 |
| Peak, 20 ms | Raw | 10.1 / 10.1 / 10.4 | 2.5 / 13.6 / 37.0 | 22.7 / 33.8 / 57.2 | 166 / 210 / 342 | 552 / 626 / 795 |
| Peak, 20 ms | Brotli | 10.1 / 10.1 / 10.3 | 2.7 / 9.3 / 47.9 | 22.9 / 29.5 / 68.1 | 169 / 199 / 409 | 359 / 397 / 998 |
| Peak, 100 ms | Raw | 50.1 / 50.1 / 50.3 | 2.5 / 6.4 / 14.3 | 102.7 / 106.7 / 114.5 | 165 / 208 / 230 | 323 / 587 / 668 |
| Peak, 100 ms | Brotli | 50.1 / 50.1 / 50.5 | 2.8 / 5.1 / 14.0 | 103.0 / 105.3 / 114.2 | 172 / 209 / 220 | 674 / 748 / 762 |
| Skew | Raw | 50.1 / 50.2 / 51.7 | 3.0 / 11.7 / 23.2 | 103.3 / 111.9 / 123.4 | 195 / 237 / 614 | 674 / 771 / 1366 |
| Skew | Brotli | 50.1 / 50.1 / 51.0 | 2.9 / 10.6 / 14.6 | 103.1 / 111.1 / 114.8 | 173 / 210 / 226 | 695 / 726 / 753 |

Median time to observe the edit was 173.4 ms raw and 172.6 ms with Brotli.
Longest measured time to an ACK was 623.6 ms raw and 629.8 ms with Brotli.
Dropped connections can leave an attempt without an observed reply.
The harness did not isolate lock wait, physical disk flush, unsent debt age
or event loop dispatch from the measured end-to-end times.

## Compression

Median usage request / ACK / live bytes in decimal MB were
184.50 / 136.88 / 78.96 raw and 7.42 / 13.28 / 6.71 with Brotli. Both
modes sent 9,460 policy bytes per run. Across all five measured Brotli
intervals the relay counted 92,029 eligible envelopes, all compressed, plus
2,012 below-threshold data or policy messages and 36,923 controls.
Each cold run separately delivered 3,160 image envelopes. Median image
traffic fell from 136.91 to 15.45 MB (88.7% reduction). Cold installation
p50 / p95 / p99 was 8.57 / 9.12 / 9.23 s raw and 8.66 / 9.40 / 9.61 s with
Brotli, from the image request to client installation notification.

The separate [codec screen](brotli_screen.c) replayed 213 synthetic bodies,
12,206,955 bytes including the small messages left raw. The encoded sizes
below include the four-byte compression length when used. CPU totals cover
204 attempts and include the round-trip byte comparison in decoding.

| Quality | Encoded bytes | Encode CPU ms | Decode CPU ms | Combined p99 ms |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 858897 | 26.4 | 9.4 | 0.88 |
| 2 | 718642 | 24.9 | 6.0 | 0.88 |
| 3 | 734349 | 32.9 | 6.1 | 1.17 |
| 4 | 734541 | 61.4 | 6.7 | 1.78 |
| 5 | 615895 | 96.5 | 6.4 | 2.95 |
| 6 | 614467 | 106.9 | 6.6 | 3.77 |

With 18 window bits and the 1,024-byte cutoff, quality 5 was within 1% of
quality 6 and used less CPU. Among the predeclared quality 2 and 4 variants,
16 bits with the 1,024-byte cutoff favored quality 2 (712,401 bytes,
25.4 ms combined CPU) over quality 4 (706,717 bytes, 45.4 ms). Reducing
the cutoff to 512 bytes saved nothing and raising it to 4,096 bytes
increased those sizes to 776,239 and 773,327. Neither the isolated screen
nor these host-specific results validate a different production default.
