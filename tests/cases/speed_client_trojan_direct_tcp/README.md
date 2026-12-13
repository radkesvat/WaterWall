# SpeedTestClient through a direct Trojan TCP pair

Runs `SpeedTestClient -> TrojanClient -> TrojanServer -> SpeedTestServer`
with one bidirectional stream and payload verification. The three-second
watchdog requires the speed-test HELLO to progress before the 60-second
Trojan idle header timer. The initial Trojan request carries the speed-test HELLO.

Run `ctest --preset linux --output-on-failure --no-tests=error -R '^waterwall\.speed_client_trojan_direct_tcp$'`.
This functional smoke check uses no sockets. The [runner](../../README.md#runner-verdicts)
requires a successful verified client summary with traffic in both directions.
