# Keepalive roundtrip

## Topology

- `tester-client`: `TesterClient` → `keepalive-client`
- `keepalive-client`: `KeepAliveClient` → `keepalive-server`
- `keepalive-server`: `KeepAliveServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.keepalive_roundtrip`
