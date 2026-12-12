# Mux udp boundaries probe


Exercises UdpOverTcp datagram framing over Mux byte streams with the topology in this directory.

Configured nodes and onward edges (`next`; listeners/connectors form the OS transport boundaries):

- `udp-ingress`: `UdpListener` → `udp-framing-client`
- `udp-framing-client`: `UdpOverTcpClient` → `mux-client`
- `mux-client`: `MuxClient` → `tcp-out`
- `tcp-out`: `TcpConnector` (terminal or independently bound endpoint)
- `tcp-in`: `TcpListener` → `mux-server`
- `mux-server`: `MuxServer` → `udp-framing-server`
- `udp-framing-server`: `UdpOverTcpServer` → `udp-egress`
- `udp-egress`: `UdpConnector` (terminal or independently bound endpoint)

Scenario choices: `mux-client.mode="fixed-connections-count"`, `mux-client.per-worker-connections-count=1`. These values define the workload/edge case and are not tuning advice.

One child sends an empty first datagram and receives an empty reply before
exchanging nonempty datagrams. Each empty datagram travels through the MUX
stream as the two UdpOverTcp length bytes `00 00`.

The [probe](probe.py) describes the exchange and its byte/order/exit assertions. It runs against the private copy made by the probe runner.

CTest selections and overrides:

- `waterwall.mux_udp_boundaries_probe` uses Reactive Mux with WATERWALL_TEST_SPLICE=true.
- `waterwall.mux_udp_boundaries_no_splice_probe` uses Reactive Mux with WATERWALL_TEST_SPLICE=false.
- `waterwall.mux_credit_udp_boundaries_probe` and `waterwall.mux_credit_udp_boundaries_no_splice_probe` select Credit Mux with `"flow-control": "credit"` in [private copies](../../mux_credit_case.py) with splice enabled and disabled respectively.

Prerequisites: The production build and Linux user/network namespace support. Loopback endpoints live inside the namespace harness.

Success: The probe must finish all of its explicit assertions within the registered deadline and the enclosing runner must accept the runtime exit/markers.

Discover properties with `ctest --preset linux -N -V -R '^waterwall\.mux_udp_boundaries_probe$'`. Execute through the [lane wrapper](../../run_test_lane.sh) using the registered lane; privileged/external and speed cases keep their own prerequisites/serialization.

Generated core settings, logs and mutable inputs belong to the private run directory. Failures/skips retain initialized artifacts; `WATERWALL_TEST_KEEP_RUN_DIR=1` also retains success. See the [test workflow](../../README.md).
