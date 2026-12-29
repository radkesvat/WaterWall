# Obfuscator TLS-like packet record roundtrip

## Topology

`TesterClient` → `ObfuscatorClient` → `ObfuscatorServer` → `TesterServer`

## Settings

Both testers use packet mode with nine chunks per worker. Both obfuscators
use XOR key 60, `skip=none` and `tls_record_header=true`.

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.obfuscator_tls_record_roundtrip`

On the request path, `ObfuscatorClient` wraps each packet in one TLS-like
record and `ObfuscatorServer` strips the header and restores the packet.
The roles reverse for replies. Each tester checks the packet sizes, order
and contents it receives.
