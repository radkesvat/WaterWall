# ENet service close probe

Closes the service side right after a large response and checks that the client still receives all of it.

## Topology

- `udp-path-listener`: `TcpListener` → `udp-path-client`
- `udp-path-client`: `EnetClient` → `udp-out`
- `udp-out`: `UdpConnector` (UDP to `udp-in`)
- `udp-in`: `UdpListener` → `udp-path-server`
- `udp-path-server`: `EnetServer` → `udp-path-service`
- `udp-path-service`: `TcpConnector` (the probe's service)
- `direct-listener`: `TcpListener` → `direct-client`
- `direct-client`: `EnetClient` → `direct-server`
- `direct-server`: `EnetServer` → `direct-service`
- `direct-service`: `TcpConnector` (the probe's service)

The probe's service reads a short request, writes a 4 MiB response and closes at once. On the UDP path `EnetServer` therefore receives `Finish` while the end of the response is still queued in ENet. Three rounds run on each chain. Both clients set `incoming-bandwidth` to 65536, which gives the server ENet's smallest reliable window (4,096 bytes) and paces the transfer so the run does not depend on loopback buffer sizes.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.enet_service_close_probe`

Every round receives the exact response and then EOF within 10 seconds. A short response, a missing EOF, a timeout or an early runtime exit fails.

This case verifies that `EnetServer` finishes the previous side only after ENet has delivered the data queued before a service-side close.
