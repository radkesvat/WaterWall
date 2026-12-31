# Disabled DomainResolver between packet bridges

`waterwall.domainresolver_packet_bridge_roundtrip` uses these configured
`next` links on each of the four workers.

```text
client        → client-bridge
to-server     → resolver → to-client
server-bridge → server
```

The client Bridge pair sends Init and requests downstream through the
disabled resolver. The server pair turns them upstream to TesterServer.
Est and replies travel upstream through the resolver on the way back.
TesterClient waits for Est before sending, so losing that event stalls
the exchange. No DNS lookup is needed.

The [roundtrip runner](../../README.md#runner-verdicts) requires all workers
to verify their three replies and the process to exit successfully.
