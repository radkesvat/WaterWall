# Encryption small frame roundtrip

## Topology

- `tester-client`: `TesterClient` → `enc-client`
- `enc-client`: `EncryptionClient` → `enc-server`
- `enc-server`: `EncryptionServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.encryption_small_frame_roundtrip`

This case verifies the encryption pair with `max-frame-size=4096`, so the framing logic is exercised even when the harness uses
  larger stream buffers.
