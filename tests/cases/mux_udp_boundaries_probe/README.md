# Mux udp boundaries probe

Exercises UdpOverTcp datagram framing over Mux byte streams with the topology in this directory.

## Topology

- `udp-ingress`: `UdpListener` → `udp-framing-client`
- `udp-framing-client`: `UdpOverTcpClient` → `mux-client`
- `mux-client`: `MuxClient` → `tcp-out`
- `tcp-out`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-in`: `TcpListener` → `mux-server`
- `mux-server`: `MuxServer` → `udp-framing-server`
- `udp-framing-server`: `UdpOverTcpServer` → `udp-egress`
- `udp-egress`: `UdpConnector` (terminal or independently bound endpoint)

## Settings

`mux-client.mode="fixed-connections-count"`, `mux-client.per-worker-connections-count=1`.

The TCP carrier can start listening before the UDP ingress binds. The probe
waits up to five seconds for both listener messages in its private `stdout.log`
so the first datagram can open a Mux child without any warmup traffic.

The first client opens its child with an empty datagram and receives an empty
reply before exchanging nonempty datagrams. Each empty datagram travels through
the Mux stream as the two UdpOverTcp length bytes `00 00`.

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

## [Probe](../../README.md#runner-verdicts)

- `waterwall.mux_udp_boundaries_probe` uses Reactive Mux with WATERWALL_TEST_SPLICE=true.
- `waterwall.mux_udp_boundaries_no_splice_probe` uses Reactive Mux with WATERWALL_TEST_SPLICE=false.
- `waterwall.mux_credit_udp_boundaries_probe` and `waterwall.mux_credit_udp_boundaries_no_splice_probe` select Credit Mux with `"flow-control": "credit"` in [private copies](../../mux_credit_case.py) with splice enabled and disabled respectively.
