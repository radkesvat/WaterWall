# MUX first frame probe

Splits the carrier's bytes into separate small reads so that a child's first DATA frame reaches `MuxServer` in pieces, and checks that `VlessServer` still accepts the UUID.

Configured nodes and onward edges (`next`; listeners/connectors form the OS transport boundaries):

- `application`: `TcpListener` → `vless-client`
- `vless-client`: `VlessClient` → `mux-client`
- `mux-client`: `MuxClient` → `carrier-out`
- `carrier-out`: `TcpConnector` (the probe's splitting relay, which connects to `carrier-in`)
- `carrier-in`: `TcpListener` → `mux-server`
- `mux-server`: `MuxServer` → `vless-server`
- `vless-server`: `VlessServer` → `destination`
- `destination`: `TcpConnector` (the probe's service)

CTest selections and overrides:

- `waterwall.mux_first_frame_probe` uses Reactive Mux by default.
- `waterwall.mux_credit_first_frame_probe` selects Credit Mux with `"flow-control": "credit"` on both endpoints in a [private copy](../../mux_credit_case.py).

Each round sends the service response and immediately closes its write side. Both directions must carry the exact bytes and the client must receive EOF after the response. Without whole first frames `VlessServer` logs `rejected segmented UUID authentication` and closes the line.
