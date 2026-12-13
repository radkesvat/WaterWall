# Mux direct pair

## Topology

- `speedtest-client`: `SpeedTestClient` → `mux-client`
- `mux-client`: `MuxClient` → `mux-server`
- `mux-server`: `MuxServer` → `speedtest-server`
- `speedtest-server`: `SpeedTestServer` (terminal or independently bound endpoint)

## Settings

`speedtest-client.verify-payload=true`, `speedtest-client.mode="tcp"`, `speedtest-client.direction="bidirectional"`, `speedtest-client.duration-ms=2000`, `speedtest-client.warmup-ms=250`, `speedtest-client.connection-count=16`, `speedtest-client.payload-size=32768`, `speedtest-client.json-summary=true`, `speedtest-client.terminate-on-complete=true`, `mux-client.mode="fixed-connections-count"`, `mux-client.per-worker-connections-count=1`, `mux-client.child-buffer-limit=67108864`, `mux-server.child-buffer-limit=67108864`, `speedtest-server.json-summary=true`.

## [SpeedTestClient](../../README.md#runner-verdicts)

- `waterwall.speedtest_mux_direct_pair`

## Paired flow-control checks

Use the [shared comparison runner](../mux_tcp_sandwich/README.md#paired-mux-measurements)
to exercise direct reentrant delivery without a TCP carrier. This short
bidirectional correctness check uses one fixed parent on one worker.

```bash
bash tests/run_in_network_namespace.sh \
  python3 tests/speedtests/mux_tcp_sandwich/run.py \
  --binary build/linux/Release/Waterwall --flow-control credit --topology direct \
  --direction both --streams 4 --smoke
```

Use `--flow-control reactive` for the Reactive Mux baseline. The runner sets
the same protocol on both endpoints and checks each peer report
against the client's aggregate transfer counts. An inline client Finish can
unwind the server before its separate local summary. The shared instructions
cover measurement duration, gates, artifacts and workload selection.
