# Obfuscator tls record roundtrip

## Topology

- `tester-client`: `TesterClient` → `obfuscator-client`
- `obfuscator-client`: `ObfuscatorClient` → `obfuscator-client-bridge`
- `obfuscator-client-bridge`: `Bridge` paired with `obfuscator-server-bridge`
- `tester-server`: `TesterServer` → `obfuscator-server`
- `obfuscator-server`: `ObfuscatorClient` → `obfuscator-server-bridge`
- `obfuscator-server-bridge`: `Bridge` paired with `obfuscator-client-bridge`

## Settings

`tester-client.packet-mode=true`, `tester-server.packet-mode=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.obfuscator_tls_record_roundtrip`

This case verifies the same obfuscation pair while also exercising TLS-like record wrapping and stripping.

The paired Bridge reverses callback direction. Both Obfuscator nodes therefore use the Client role, with their encoded side facing their respective Bridge. The TCP loopback case separately covers the ordinary Client/Server deployment.
