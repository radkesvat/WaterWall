# Encryption roundtrip

## Topology

- `tester-client`: `TesterClient` → `enc-client`
- `enc-client`: `EncryptionClient` → `enc-server`
- `enc-server`: `EncryptionServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.encryption_roundtrip`

This case verifies the default `EncryptionClient` and `EncryptionServer` framing pair across the full tester payload sequence.
