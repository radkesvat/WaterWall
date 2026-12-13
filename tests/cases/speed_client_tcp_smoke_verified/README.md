# SpeedTestClient verified TCP smoke

Exercises `SpeedTestClient -> TcpConnector -> loopback TcpListener -> SpeedTestServer`
with one worker, two bidirectional connections, 32 KiB payloads, no warmup and
250 ms of transfer. `verify-payload=true` checks payload contents.

Run `ctest --preset linux --output-on-failure --no-tests=error -R '^waterwall\.speed_client_tcp_smoke_verified$'`.

The functional lane runs this case inside a private network namespace. The
[runner](../../README.md#runner-verdicts) requires one client summary for
both connections, traffic in both directions and exit 0 within ten seconds.
This smoke test has no throughput threshold.

The [longer workload](../../speedtests/tcp_loopback/README.md) runs only in the speed lane.
