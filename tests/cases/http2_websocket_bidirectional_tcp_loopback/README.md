# HTTP/2 WebSocket bidirectional TCP loopback

Exercises the supported HTTP/2 extended CONNECT WebSocket transport across a real
TCP socket, including HttpServer's independent owned service line. Both HTTP
nodes use `http-version: 2` with WebSocket enabled. The client waits for the
server's SETTINGS_ENABLE_CONNECT_PROTOCOL and submits CONNECT with
`:protocol: websocket`; this is the existing protocol implementation.

Configured nodes and onward edges (`next`; TCP endpoints form the OS boundary):

- `tester-client`: `TesterClient` → `http-client`
- `http-client`: `HttpClient` → `tcp-connector`
- `tcp-connector`: `TcpConnector` on loopback
- `tcp-listener`: `TcpListener` → `http-server`
- `http-server`: `HttpServer` → `tester-server`
- `tester-server`: `TesterServer`

The workload matches the HTTP/1 WebSocket loopback case: early responses are
allowed and the service streams its response while receiving the request. The
client preserves all eleven verification chunks (3,216,936 bytes), sends at most
16 KiB per dispatch and yields for 1 ms between deliveries. This gives the socket
and HTTP/2/WebSocket handshakes time to progress within HTTP's existing 2 MiB
byte / 8 MiB charge waiting budget. The configured host, path, origin and
subprotocol must agree at both peers.

The integration verifies payload integrity, bidirectional progress and clean
shutdown through the real transport. Deterministic
`waterwall.httpserver_reentrant_finish_unit` separately proves that exact service
Finish returns with its owned line dead while a distinct HTTP/2 wire can drain.
The existing HTTP/1-only WebSocket case remains registered to cover its original
single-line geometry.

CTest selection:

- `waterwall.http2_websocket_bidirectional_tcp_loopback`

Prerequisites: production build and Linux user/network namespace support. The
loopback endpoints run inside the namespace harness.

Success requires TesterClient's all-worker completion marker before the deadline.
The roundtrip runner then accepts exit 0 or its expected SIGTERM status 143;
early exit, a missing marker or another status fails. Discover properties with
`ctest --preset linux -N -V -R '^waterwall\.http2_websocket_bidirectional_tcp_loopback$'`
and execute through the [lane wrapper](../../run_test_lane.sh). Generated core
settings, logs and mutable inputs belong to the private run directory. Failures
retain initialized artifacts; `WATERWALL_TEST_KEEP_RUN_DIR=1` retains successful
runs too. See the [test workflow](../../README.md).
