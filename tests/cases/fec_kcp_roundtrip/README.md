# KCP over standalone FEC

`waterwall.fec_kcp_roundtrip` sends the bidirectional Tester workload through
the following direct chain.

```text
TesterClient → KcpClient → FecClient → FecServer → KcpServer → TesterServer
```

The pair wraps complete KCP datagrams including the handshake. Both KCP nodes
disable internal FEC and reserve 32 bytes of the outer 1500-byte IPv4 budget.
Same-direction handoffs can run inline. Replies wait until the current
traversal returns. This exercises queued feedback, datagram boundaries and
the default standalone FEC settings. The [UDP probe](../fec_roundtrip/README.md) controls
which original packets go missing and checks recovery.
