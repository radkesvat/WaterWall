# Reality visitor plaintext probe

## Topology

- `tester-client`: `TesterClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `reality-server`
- `reality-server`: `RealityServer` → `protected-invalid`
- `protected-invalid`: `TcpConnector` (terminal or independently bound endpoint)
- `visitor-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.reality_visitor_plaintext_probe`

This case verifies that non-TLS first bytes reaching `RealityServer` are immediately treated as visitor traffic instead of being
  held in the Reality sniff buffer.
