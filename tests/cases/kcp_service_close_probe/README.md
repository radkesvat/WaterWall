# KCP service close probe

Closes the service side right after a large response and checks that the client still receives all of it.

## Topology

- `udp-path-listener`: `TcpListener` → `udp-path-client`
- `udp-path-client`: `KcpClient` → `udp-out`
- `udp-out`: `UdpConnector` (UDP to `udp-in`)
- `udp-in`: `UdpListener` → `udp-path-server`
- `udp-path-server`: `KcpServer` → `udp-path-service`
- `udp-path-service`: `TcpConnector` (the probe's service)
- `direct-listener`: `TcpListener` → `direct-client`
- `direct-client`: `KcpClient` → `direct-server`
- `direct-server`: `KcpServer` → `direct-service`
- `direct-service`: `TcpConnector` (the probe's service)

The probe's service reads a short request, writes a 4 MiB response and closes at once, so `KcpServer` receives `Finish` while most of the response is still queued in KCP. Three rounds run on each chain. Both clients use a 128-segment `kcp-recv-window`, the smallest KCP accepts, which paces the transfer so the run does not depend on loopback buffer sizes.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.kcp_service_close_probe`

Every round receives the exact response and then EOF within 10 seconds. A short response, a missing EOF, a timeout or an early runtime exit fails.

This case verifies that `KcpServer` finishes the previous side only after KCP has delivered the data queued before a service-side close.
