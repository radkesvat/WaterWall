# SpeedTestClient through a direct Trojan UDP pair

Runs `SpeedTestClient -> TrojanClient -> TrojanServer -> SpeedTestServer`
with one bidirectional stream and payload verification. The three-second
watchdog requires the speed-test HELLO to progress before the 60-second
Trojan idle header timer. The first UDP datagram supplies the destination and opens the backend.

Run `ctest --preset linux --output-on-failure --no-tests=error -R '^waterwall\.speed_client_trojan_direct_udp$'`.
This functional smoke check uses no sockets. The [runner](../../README.md#runner-verdicts)
requires a successful verified client summary with traffic in both directions.
