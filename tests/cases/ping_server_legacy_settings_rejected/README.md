# Ping server legacy settings rejected

## Topology

- `tester-client`: `TesterClient` → `ping-server`
- `ping-server`: `PingServer` (terminal or independently bound endpoint)

## Settings

`tester-client.packet-mode=true`, `tester-client.packet-ipv4={"source-ip": "10.84.0.1", "dest-ip": "10.84.0.2", "protocol": 253, "ttl": 64}`.

## [Expected failure](../../README.md#runner-verdicts)

- `waterwall.ping_server_legacy_settings_rejected`

The runtime must exit with status `1` and include the diagnostic `PingServer: unknown setting 'strategy'`.

Contract exercised: Verify that both strict Ping parsers reject unsupported settings with the explicit unknown-setting diagnostic.
