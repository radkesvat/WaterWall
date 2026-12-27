# HTTP/2 service close probe

Checks service closure with a flow-control-blocked HTTP/2 response and exact bulk delivery through a production pair.

Configured nodes and onward edges (`next`; listeners/connectors form the OS transport boundaries):

- `application`: `TcpListener` → `http-client`
- `http-client`: `HttpClient` (HTTP/2) → `carrier-out`
- `carrier-out`: `TcpConnector` (TCP to `carrier-in`)
- `carrier-in`: `TcpListener` → `http-server`
- `http-server`: `HttpServer` (HTTP/2) → `service`
- `service`: `TcpConnector` (the probe's service)

In each production-pair round, the service reads a short request and writes a 16 MiB response.
In the first three rounds, the client acknowledges the bulk through the same chain and the
service writes the final byte and closes. In the next three rounds, the service closes as soon
as it writes the response. The HTTP/2 client can still send flow-control updates as it reads
that response. All rounds use the TCP nodes' default settings and require the exact response
followed by EOF.

Two focused cases connect directly to `carrier-in` with a raw HTTP/2 client. A
1 KiB receive window leaves a 128 KiB response blocked after the service closes.
The service-close log followed by a PING round trip establishes that WaterWall
has processed the close before the client continues:

- The client sends more request DATA, then connection and stream WINDOW_UPDATE
  frames. The closed service must receive no further data, while the client gets
  the exact response, END_STREAM, and TCP EOF.
- The client disconnects while the response is blocked. The runtime must survive
  and complete the six subsequent 16 MiB response rounds. Native HTTP transport
  tests separately verify exact cleanup of the retained session and buffers.

An independent `timed-carrier-in` → `timed-http-server` → `timed-service` chain
uses the same service. The case supplies `1000` in `line-close-timeout-ms.txt`,
setting the core `misc.line-close-timeout-ms` for the whole instance. Two further cases leave
the response blocked after the backend closes:

- The client sends no more frames. The worker sweep must close the connection.
- The client sends PING and one-byte connection/stream WINDOW_UPDATE grants every
  100 ms. PING replies and small response chunks must arrive, but neither activity
  nor progress may extend the original deadline.

Both require EOF with the exact incomplete response prefix, between 0.6 and 2.5
seconds after observing the backend close and completing a PING barrier. This leaves time for
the next one-second worker sweep. The normal transport idle timeout is much longer.

CTest selections and overrides:

- `waterwall.http2_service_close_probe` — default runner settings.

Success: the late-upload case receives the exact response and END_STREAM before
EOF, and every large-response round receives the exact response and then EOF.
Socket operations have a 10-second timeout; waiting for the service-close marker
has a 5-second deadline. The existing runner provides the overall 60-second bound.
