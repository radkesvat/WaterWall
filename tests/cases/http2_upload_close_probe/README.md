# HTTP/2 upload close probe

Checks that `HttpClient` preserves accepted request bytes after the application
closes, while its independent carrier finishes HTTP/2 output. The existing probe
runner starts the real runtime inside a private network namespace.

Raw-peer chains:

- `normal-application` (`TcpListener`, port 26800) → `normal-http`
  (`HttpClient`, default drain timeout) → `normal-carrier` (`TcpConnector`).
- `timed-application` (port 26802) → `timed-http` (`stay-alive` enabled, 1000 ms drain timeout) →
  `timed-carrier`.
- `upgrade-application` (port 26806) → `upgrade-client` (h2c upgrade) →
  `upgrade-carrier`.
- `websocket-application` (port 26807) → `websocket-client` (WebSocket over
  HTTP/2) → `websocket-carrier`.

All connect to the probe's raw HTTP/2 peer on port 26801. A 1 KiB receive window
blocks a 128 KiB request. The verbose DATA admission log proves all 128 KiB reached
HttpClient before the application closes. The TcpListener close marker followed
by a PING round trip establishes that the application Finish has completed.

Cases verify:

- The peer grants just enough stream credit to complete the accepted body.
  The last nonempty DATA carries END_STREAM, followed by TCP EOF. Response
  DATA arriving after application Finish is discarded safely. The response's
  own END_STREAM does not cancel the remaining upload.
- With `stay-alive` enabled, the peer receives the exact upload and END_STREAM.
  It completes the response and receives a PING acknowledgment. A new application
  uses a separate carrier. The first session still answers PING after its original
  upload deadline has passed, and peer GOAWAY then produces TCP EOF.
- Application Finish before the h2c handshake retains pending payload. Only after
  Finish does the peer send its 101 response and HTTP/2 settings. It acknowledges
  the client's initial SETTINGS before granting the connection credit needed to
  finish the upload. The resulting tunnel stream must deliver the exact body,
  END_STREAM, and EOF. The peer allows the existing upgrade stream cancellation
  and rejects tunnel stream cancellation.
- Application Finish before the WebSocket extended-CONNECT response retains
  pending payload. After a successful response, independently decoded masked
  binary frames must reproduce the exact body, followed by a WebSocket close,
  HTTP/2 END_STREAM, and EOF.
- A peer WebSocket Close ends the application immediately. With zero or one
  byte of credit, the carrier answers PING and waits for the remaining credit.
  With exactly six bytes available, either initially or after WINDOW_UPDATE,
  the masked Close ends in DATA with END_STREAM, followed by carrier EOF.
- The peer writes a complete response and RST_STREAM(NO_ERROR) together.
  The application must see the exact response body before EOF. The native
  wire profile fixture controls receive boundaries independently of TCP.
- With `stay-alive` enabled, silent peers still trigger the autonomous 1000 ms
  deadline for an unfinished upload. PING and one-byte window
  grants every 100 ms cause replies and real upload progress but cannot extend
  that original deadline. Both cases require EOF between 0.6 and 2 seconds after
  application close, with the exact incomplete request prefix and no END_STREAM.
- RST_STREAM(CANCEL) promptly closes the carrier and any still-open application,
  both before application Finish and while a retained upload is blocked.
- Carrier loss closes an open application and safely cancels an upload drain.

A separate production chain uses `pair-application` (port 26803) → `HttpClient`
→ `TcpConnector` → `TcpListener` (port 26804) → `HttpServer` → `TcpConnector`
→ the probe's backend (port 26805). The backend acknowledges the first 4 MiB
minus one byte. After reading that receipt, the source sends the final byte
and closes immediately. The backend verifies the complete upload and EOF.
This orders the bulk transfer and its control traffic before ordinary TCP close.

Native HTTP client fixtures separately exercise exact state, timer, and buffer
cleanup. Socket operations are bounded by 10 seconds and log barriers by 5
seconds. The case runner's overall deadline is 60 seconds.

CTest: `waterwall.http2_upload_close_probe`.

## Server receive window comparison

Using the `pair-*` chain above, a Linux Release build, one worker, the client RAM
profile and a private loopback namespace, compare fresh cleartext TCP connections.
Warm each with a verified 1 MiB upload, time through receipt of the complete
body, then verify every byte, a reply, the final byte, EOF and clean shutdown.
Apply 10 ms of netem delay in each direction only to port 26804 for the
8 MiB uploads. Remove delay for the 64 MiB uploads. Run three rounds in table
order, rotating the first row to the end after each round, delayed phase first.

| Server stream / connection bytes | Median Mbit/s at 20 ms RTT | Median Mbit/s on loopback |
| --- | ---: | ---: |
| 1048576 / 65535 | 16.18 | 5814 |
| 1048576 / 1048576 | 213.84 | 6278 |
| 4194304 / 4194304 | 846.70 | 6466 |
| 6291456 / 6291456 | 1229.33 | 6533 |

**Keep 6 MiB for both windows.** All 24 transfers passed. Require at least
20% higher delayed median and at least 85% of the first row's local median.
Choose the smallest eligible window within 5% of the best delayed median.
The comparison varies only the two JSON window settings on the same binary.
Results are host-specific and cover a single uploading stream without TLS.
