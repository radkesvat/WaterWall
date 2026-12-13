# Connection fisher encryption roundtrip

## Topology

- `tester-client`: `TesterClient` → `connection-fisher-client`
- `connection-fisher-client`: `ConnectionFisherClient` → `enc-client`
- `enc-client`: `EncryptionClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-listener`: `TcpListener` → `enc-server`
- `enc-server`: `EncryptionServer` → `connection-fisher-server`
- `connection-fisher-server`: `ConnectionFisherServer` → `tester-server`
- `tester-server`: `TesterServer` (terminal or independently bound endpoint)

## [Tester roundtrip](../../README.md#runner-verdicts)

- `waterwall.connection_fisher_encryption_roundtrip`
