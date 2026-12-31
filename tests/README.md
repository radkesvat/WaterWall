# WaterWall tests

Start from the [regression policy](https://github.com/radkesvat/WaterWall-Docs/blob/main/docs/05-devguides/part6-build-test-review.mdx#regression-policy).
Identify the failure an affected caller could observe. Reuse an existing check
or extend the closest fixture. Run all focused cases covering the change,
its callers and relevant failure paths.

## Run focused tests

Use CTest from the repository root. Discover names with `-N`, then confirm
the selected cases ran. `--no-tests=error` catches empty selections but
cannot catch a missing member of a larger group.

**Native fixtures** use a separate no-LTO build. CTest builds each selected
target. Choose Debug for assertions, Release for optimized or `NDEBUG` behavior,
and both when they cover distinct risks.

```bash
cmake --preset linux-unit-tests
ctest --preset linux-unit-debug -N -R 'http.*chunk'
ctest --preset linux-unit-debug --output-on-failure --no-tests=error \
  -R '^waterwall\.(http_chunk_decoder|http(client|server)_chunked_terminator)_unit$'
```

**Linux integrations** use the production build. Deterministic cases need
`unshare`, `ip` and private network namespaces with loopback. Keep namespace
isolation enabled. Use Python without optimization flags or `PYTHONOPTIMIZE`.

```bash
cmake --preset linux
cmake --build --preset linux --config Release --target Waterwall -j8
bash tests/run_test_lane.sh preflight build/linux Release
ctest --preset linux -N -V -R '^waterwall\.tls_roundtrip$'
ctest --preset linux --output-on-failure --no-tests=error -R '^waterwall\.tls_roundtrip$'
```

For direct debugging use the [namespace wrapper](run_in_network_namespace.sh).
Keep privileged work in disposable private namespaces. The full functional lane
also needs the pinned peer tools and `WaterwallLoadTest` for forced-load WireGuard
cases. The unfiltered `linux` preset includes privileged and live-network cases.
Use [Part 6](https://github.com/radkesvat/WaterWall-Docs/blob/main/docs/05-devguides/part6-build-test-review.mdx#whole-production-lanes)
for prerequisites and lane commands. To discover opt-in speed or stress cases,
use `ctest --test-dir build/linux -C Release -N -V -L 'speedtest|stress'`.

## Runner verdicts

| Runner | Required evidence |
| --- | --- |
| [Tester roundtrip](run_waterwall_case.sh) | All worker lines report success before the deadline, then exit 0 or the expected SIGTERM status 143. The [shutdown case](cases/shutdown_production_sequence/README.md) requires natural exit 0. |
| [Expected failure](run_waterwall_expected_failure_case.sh) | The designated exit status and cause. Verify rollback and finalization separately in native fixtures. |
| [Probe](run_waterwall_probe_case.sh) | The probe completes its exchange, the runtime stays alive until cleanup and exits with an accepted status. [Privileged probes](run_waterwall_privileged_probe_case.sh) also check prerequisites before setup. |
| [Packet analysis](run_packet_analysis_case.sh) | Exit 0, expected report fields and table values, and no report on stdout. A partial histogram expectation checks only the specified columns. |
| [SpeedTestClient](run_waterwall_speedtest.sh) | Exit 0 and one successful client summary with the configured stream count, verification mode and positive measured bytes in each enabled direction. Failed streams, validation errors and unexpected loss fail the case. The [UDP socket workload](speedtests/udp_over_tcp_udp_sandwich/README.md) reports loss separately. Throughput is diagnostic. |

Short SpeedTestClient smoke checks run in the functional lane. Serial speed
workloads and sustained stress probes are opt-in. The [CI guide](https://github.com/radkesvat/WaterWall-Docs/blob/main/docs/05-devguides/validation/test-infrastructure.mdx#ci-coverage)
explains required jobs, manual selections and test reports.

## Troubleshooting

- **Missing case** — Check the preset, build configuration, feature flags and
  labels. A skip leaves the path unverified. For a cold native dependency,
  prebuild the named target in the same tree. Keep manual builds out of a
  tree while its test runner holds the lock.
- **Failed run** — Inspect the printed directory. Native build and child
  output are separate under `<build>/test-runs/<configuration>/<test-name>/`.
  Shell cases copy inputs under `TMPDIR`. Keep source fixtures immutable.
  Failures, timeouts, interruptions and initialized skips retain artifacts.
  Success removes them by default, including accepted expected failures.
  Set `WATERWALL_TEST_KEEP_RUN_DIR=1` to keep successes. Only
  [clean generated outputs](cleanup_generated_outputs.sh) in idle trees.
- **Unexpected process exit** — Use verbose CTest with
  `WATERWALL_TEST_SHOW_STDOUT_ON_SUCCESS=1` for captured successful stdout.
  The ordinary Tester runner allows 0.5 seconds for natural exit after
  success. Override with `WATERWALL_TEST_SUCCESS_EXIT_GRACE_SECONDS=5`
  for debugging.

## Find or extend a fixture

- [Configured paths](l4_payload_topology_test.py) runs as `waterwall.configured_paths`
  with one worker in a private loopback namespace. A TcpListener → Template
  relays → BlackHole chain must reach worker startup at 256 instances. A
  257th instance, whether declared or inserted by TcpConnector, must trigger
  the chain limit. A separate cycle must fail even with a valid chain present.
- [Tunnel dispatch](unittests/net/tunnel_dispatch_test.c) runs as
  `waterwall.tunnel_dispatch_unit`. Use the [managed cases](unittests/net/tunnel_dispatch_managed.h)
  for hold, replay, both release orders and wake ordering.
  [Retry cases](unittests/net/tunnel_dispatch_managed_retry.h) check one
  reference per parked or ready retry, same-role coalescing, line failure
  on a conflicting role and reuse after cancellation or entry.
  [Isolation cases](unittests/net/tunnel_dispatch_managed_isolation.h)
  vary the line, slot and direction independently and keep input release
  separate. The [lifecycle cases](unittests/net/tunnel_dispatch_managed_lifecycle.h)
  check one terminal retry for the selected role and writer drain promotion.
  In the [budget cases](unittests/net/tunnel_dispatch_budgets.h)
  derive record capacity from `tunnelQueuedEventSize()`. A custom Payload
  binding cannot enlarge the WW control allowance. Use real empty Payloads
  for large normal backlogs. The packet burst exercises separate rules.
- The [public header fixture](unittests/base/wwapi_header_test.c) runs as
  `waterwall.wwapi_header_unit`. It checks the node API through `wwapi.h`
  alone before selecting a logger. The [compile probes](unittests/portable_contract_tests.cmake)
  check component headers in isolation and keep private dispatch helpers out
  of `wwapi.h`. Disable precompiled headers and unity builds for this target
  so another source cannot supply a missing declaration.
- The [external-node fixture](unittests/external_node_abi.cmake) runs as
  `waterwall.external_node_abi_v3_unit`. Keep the module header-only. The
  host supplies its input operations explicitly so the library can consume
  an empty stream item and a packet with checksum intent. The host checks
  pressure, cancels and rearms a producer retry and verifies that an idle
  producer stays idle. The loaded node records retries and separate packet
  events. Run the [callback policy](tunnel_callback_dispatch_policy_test.py)
  in the production tree as `waterwall.tunnel_callback_dispatch_policy`.
- [Native sources](unittests/README.md) map component and runtime checks to
  their owners. [Shared support](support/README.md) supplies opt-in C fixtures,
  Python helpers and shell mechanics.
- Look under `cases/<name>/` or `speedtests/<name>/` for topology, stimulus,
  verdict and unusual requirements. Keep JSON valid. Put a deliberate worker
  override in `workers.txt` and explain it alongside the case. Record why settings
  such as `allow-early-response` or `streaming-response` matter to the workload.
- Use the owning [CMake fragment](cmake/README.md) to register a case explicitly.
  Keep runner regression inputs under `fixtures/`. [Diagnostic benchmarks](benchmarks/README.md)
  have separate targets and are excluded from ordinary CTest gates.
