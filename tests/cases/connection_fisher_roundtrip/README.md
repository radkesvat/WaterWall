# Connection fisher roundtrip

## Topology

- `tester-client`: `TesterClient` → `connection-fisher-client`
- `connection-fisher-client`: `ConnectionFisherClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `connection-fisher-server`
- `connection-fisher-server`: `ConnectionFisherServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.connection_fisher_roundtrip`

This case verifies that `ConnectionFisherClient` and `ConnectionFisherServer` complete their `5`-byte probe handshake and
  preserve the tester roundtrip across a real TCP loopback transport.
