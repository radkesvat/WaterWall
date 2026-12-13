# sniffrouter_tls_sni_camouflage_probe

## Execution and checks

Shared SniffRouter/TlsServer SNI fixture: matching/unknown/absent SNI and plain HTTP routing to protected/cover peers, followed by final connection accounting. Local TLS credentials and bounded messages/diagnostics; joined peer errors surface. Namespace harness owns runtime.

Topology: tcp-listener: TcpListener → sniff-router; sniff-router: SniffRouter → cover-connector; protected-tls-server: TlsServer → protected-connector; protected-connector: TcpConnector; cover-connector: TcpConnector.

The case requests 1 workers; the override is part of its scenario.

See [probe.py](probe.py) for the exact staged inputs and observable checks. Run through CTest so namespace/privilege prerequisites and private artifacts are preserved.

CTest: `waterwall.sniffrouter_tls_sni_camouflage_probe`.

The route sets `"detection": "tls"`. Matching SNI reaches the protected
`TlsServer` branch. With mismatched or absent SNI, the default peer completes
TLS and records the observed SNI. Both plaintext requests must reach the default
peer byte for byte and receive HTTP 400, even when the `Host` header matches
the configured domain. This last case catches accidental HTTP Host detection.
