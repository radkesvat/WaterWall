# WireGuard settings validation

`waterwall.wireguard_client_multiple_peers` supplies two entries in the client's
peer list. The [expected-failure runner](../../README.md#runner-verdicts)
requires exit 1 and the WireGuardClient settings diagnostic. Check rollback
separately in native lifecycle fixtures.
