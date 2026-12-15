<!--
Documentation version: 155
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/HttpServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/HttpServer.mdx, and all files must keep the same documentation version.
-->

# HttpServer Node

## Overview

`HttpServer` is the inverse of `HttpClient`.

It accepts an HTTP request stream from its upstream side, strips HTTP framing, and forwards only the request body to the next tunnel. In the other direction, it takes response body payload from the next tunnel and wraps it as HTTP/1.1 or HTTP/2.

When `websocket` mode is enabled, it validates a WebSocket opening handshake first and then treats subsequent payload as WebSocket frames instead of HTTP body data.

This tunnel does not terminate TLS by itself. If your wire protocol is HTTPS, you need another tunnel before it that already turned TLS records back into plain HTTP bytes.

### What It Does

- Detects or enforces HTTP/1.1 versus HTTP/2.
- Parses HTTP/1.1 request headers.
- Accepts direct HTTP/2 preface or optional `h2c` upgrade.
- Forwards only request body payload upstream.
- In split mode, emits upstream `Finish` when the separate upload body is complete.
- Wraps downstream response payload as HTTP/1.1 chunked response body or HTTP/2 DATA frames.
- Can accept WebSocket over HTTP/1.1 upgrade or direct HTTP/2 extended CONNECT.

This node consumes HTTP request headers and generates HTTP response headers internally.

## Typical placement

A common layout is:

- `TcpListener`
- optional TLS-decoding tunnel
- `HttpServer`
- some application or payload-processing tunnel

Example:

- `TcpListener -> HttpServer -> SomeServiceTunnel`

or, for decrypted HTTPS traffic:

- `TcpListener -> SomeTlsDecodeTunnel -> HttpServer -> SomeServiceTunnel`

## Minimal practical example

Node fragment; define the referenced neighbors and peers in the same deployment.

This HTTP/1.1 node fragment pairs with HttpClient using the same host, path and method. Define `service-node` for the decoded payload. HTTPS requires TLS termination before this node; HttpServer itself handles only the HTTP framing.

```json
{
  "name": "http-server",
  "type": "HttpServer",
  "settings": {
    "http-version": 1,
    "host": "example.com",
    "path": "/api/upload",
    "method": "POST"
  },
  "next": "service-node"
}
```

See [Configuration](#configuration) for defaults and conditional requirements and [Usage and troubleshooting](#usage-and-troubleshooting) for complete examples and operational limits.

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"HttpServer"`.

#### `settings`

There are no tunnel-specific mandatory settings.

If omitted, the current implementation defaults to:

- HTTP mode: `both`
- expected method: `POST`
- expected path: `/`
- response status: `200`

### Optional `settings` Fields

#### Protocol choice

- `http-version` `(number or string)`
  Selects protocol mode.

  Omit `http-version` for `"both"`. Numeric values must equal `1`, `1.1` or
  `2` (including `2.0`). Other numbers such as `1.5`, unsupported strings
  and other JSON types fail at startup.

  - HTTP/1.1 uses `"1"`, `"1.1"`, `"http1"` or `"http1.1"`
  - HTTP/2 uses `"2"`, `"2.0"`, `"http2"` or `"h2"`
  - `"both"`, `"any"`, `"auto"` or `"1.1+2"` enable protocol detection

#### HTTP metadata

- `host` `(string)`
  Optional expected HTTP `Host`.

  If set, mismatched HTTP/1.1 requests are rejected.

- `path` `(string)`
  In single mode, match the entire request path including any query string.
  Split mode uses path templates and separate field checks.
  Default: `"/"`

- `method` `(string)`
  Expected request method.
  Default: `"POST"`

  A `HEAD` response cannot carry tunnel data. Only the upload half of a split
  connection can use `HEAD`.

  For HTTP body transport, `HttpServer` rejects `method: "CONNECT"` at startup
  when `http-version` is `2` or `"both"`. Even with a custom upgrade token,
  `"both"` allows direct HTTP/2. Use `POST` on both nodes.

  In `websocket` mode, HTTP method validation switches to the WebSocket rules:
  - HTTP/1.1 requires `GET`
  - HTTP/2 requires extended `CONNECT`

- `status` `(integer)`
  Response status code to send back.
  Default: `200`

  Use an integer from `200` through `599`, excluding `204`, `205` and `304`.
  WebSocket accepts `100` through `599` but generates its own handshake status.

- `content-type` `(string)`
  Optional response content type emitted automatically.

  The built-in table matches the complete media type, so `font/woff2` remains distinct from `font/woff`.

- `headers` `(object)`
  Extra response headers.

  Each key is the header name and each value must be a string.
  HTTP/2 includes all eligible string headers. It skips pseudo-headers such as `:status` and connection-specific fields such as `Upgrade`.

- `no-split-upload-buffering-limit` `(boolean)`
  When enabled, SplitHttp will not close connections if the upload side sends too much data before the corresponding download connection has joined.

  This option is currently considered mainly useful for multi-worker test scenarios, such as http1_bidirectional_tcp_loopback, where the TestClient sends all chunks immediately after the connection is established.
  Default: `false`

#### Upgrade and WebSocket

- `upgrade` `(boolean)`
  Only meaningful when `http-version` is `both`.

  If enabled, the server can accept HTTP/1.1 upgrade requests.

  Default upgrade protocol:
  - `Connection: Upgrade, HTTP2-Settings`
  - `Upgrade: h2c`
  - `HTTP2-Settings: ...`

  Default:
  - `true` when `http-version` is `both`
  - `false` otherwise

- `upgrade-protocol` `(string)`
  Optional HTTP/1.1 upgrade protocol token to accept instead of the default `h2c`.

  When this is set to a value other than `h2c`:
  - the server expects `Connection: Upgrade`
  - the server expects `Upgrade: <your-token>`
  - after a successful `101`, the tunnel switches to raw bidirectional byte forwarding

- `upgrade-request-headers` `(object)`
  Optional required headers that must appear on the HTTP/1.1 upgrade request before the upgrade is accepted.

- `upgrade-response-headers` `(object)`
  Optional extra headers to include only on the HTTP/1.1 `101 Switching Protocols` response.

- `websocket` `(boolean)`
  Enables WebSocket mode.
  Default: `false`

  When enabled:
  - HTTP request-body parsing is replaced with WebSocket frame parsing after handshake success
  - downstream payload buffers are sent as WebSocket binary frames
  - downstream `Finish` sends a WebSocket close frame before the real Waterwall finish

- `websocket-origin` `(string)`
  Optional expected `Origin` value for the WebSocket opening handshake.

- `websocket-subprotocol` `(string)`
  Optional subprotocol to require and echo back in the handshake response.

#### Split requests

- `http1-mode` `(string)`
  Selects the HTTP/1.1 transport shape.

  Supported values:
  - `"single"`: the existing one-connection HTTP/1.1 behavior
  - `"split"`: pair separate upload and download HTTP/1.1 connections into one logical Waterwall line

  Default: `"single"`

  `HttpClient` and `HttpServer` are always full duplex in single mode. Waterwall `Finish` is a full teardown with no half-close, so an HTTP request or response body ending never closes the tunnel line on its own. `http1-mode = "split"` is the only shape where a body end propagates: the upload half is a separate connection, and its end is the in-band signal that the peer stopped sending.

- `split` `(object)`
  Optional settings for `http1-mode = "split"`.

  Split mode requires `http-version = 1` and cannot be combined with `websocket`.

  Common fields:
  - `upload-method` default: the top-level `method`
  - `download-method` default: `"GET"`
  - `upload-path` default: the top-level `path`
  - `download-path` default: the top-level `path`
  - `id-placement`: `"query"`, `"header"`, `"cookie"`, or `"path"`; default `"query"`
  - `id-name`: default `"wwid"`
  - `direction-placement`: `"query"`, `"header"`, `"cookie"`, or `"path"`; default `"query"`
  - `direction-name`: default `"wwdir"`
  - `upload-value` / `download-value`: default `"upload"` / `"download"`
  - `token`, `token-placement`, `token-name`: optional required shared token metadata

  Path templates accept `{id}`, `{direction}`, `{cache}` and `{token}` in any order.
  For each field placed in the path, include its placeholder before `?` in both
  templates. For example, `/ww/{direction}/{id}.bin` puts the direction first
  and keeps the literal `.bin` suffix. Values are inserted without URL encoding.

  `HttpClient` emits 32 hexadecimal characters for `{id}` and 16 for `{cache}`.
  Direction matching ignores case. The token must match exactly.
  Cache-bypass options and per-half request headers belong to `HttpClient`.

#### HTTP/2 flow control

| Field | Default in bytes | Description |
|---|---|---|
| `http2-stream-window` | `6291456` | Initial receive window for request DATA on the stream. |
| `http2-connection-window` | `6291456` | Receive window for request DATA across the connection. |
| `http2-data-limit` | `16777216` | Limit applied separately to queued response DATA and its retained buffer charge. |

Use integer byte counts from `65535` through `2147483647` for each window and
`2097152` through `2147483647` for the queue limit. DATA needs credit in both
windows. If either runs out, the sender waits for more credit. The queue limit
applies to data held at one time, so transfers may exceed it in total.

#### Closing and diagnostics

- `close-drain-timeout-ms` `(integer)`
  Maximum time to finish a response in `2` or `"both"` mode, including pending
  handshakes and HTTP/2 WebSocket Close replies.
  Default: `30000` milliseconds. Allowed range: `1` to `86400000` inclusive.
  See [Direct HTTP/2 behavior](#direct-http2-behavior) for timing and cancellation.

- `verbose` `(boolean)`
  Enables extra debug logging for protocol detection, handshakes, and framing flow.
  Default: `false`

  Rejections and protocol errors are still logged even when this is `false`.

## Usage and troubleshooting

### Configuration Example

```json
{
  "name": "http-server",
  "type": "HttpServer",
  "settings": {
    "http-version": "both",
    "upgrade": true,
    "websocket": false,
    "host": "example.com",
    "path": "/api/upload",
    "method": "POST",
    "status": 200,
    "content-type": "application/json",
    "headers": {
      "cache-control": "no-store",
      "x-powered-by": "waterwall"
    }
  },
  "next": "service-node"
}
```

### Notes And Caveats

- `HttpServer` is an HTTP framing tunnel, not a TLS tunnel.
- HTTP/1.1 request validation checks method, path, and optional host.
- Current HTTP/2 code is single-stream oriented and does not expose request metadata to the next tunnel.
- HTTP/2 request validation checks method, path, and optional authority/host before forwarding body bytes.
- In WebSocket mode, handshake-critical headers are generated by the tunnel and conflicting duplicates from `headers` are ignored.
- Response headers are always generated by this tunnel; the next tunnel supplies only response body payload and finish events.
- Automatic `Content-Type` emission only works for content types recognized by Waterwall's internal table. For custom values, add the header manually in `headers`.
- This tunnel reserves `required_padding_left = 16` so HTTP/1.1 chunks and small tunnel frames can prepend protocol bytes efficiently. HTTP/2 DATA is emitted through nghttp2, not hand-packed into caller buffers.

## Advanced behavior

### HTTP/1.1 request handling

Incoming chunk bodies are forwarded as bytes arrive, without waiting for the complete chunk. Chunk-size lines are limited to 1 KiB including extensions and CRLF; trailers are limited to 16 KiB in total including their terminators. Initial HTTP headers remain limited to 64 KiB. Invalid framing or an exceeded limit closes the affected connection. A body prefix may already have been forwarded when a malformed later chunk terminator is detected.

For HTTP/1.1, `HttpServer` parses request headers internally.

It validates:

- method
- path
- optional host

Method, path or host mismatches close the line without an application response.
Both single and split mode check all framing fields before an upgrade, pairing or
body delivery. Invalid framing fields produce an empty HTTP 400 response and close
only the rejected connection. See the [request framing rules](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/protocols/http#http-receive-framing-and-retention).

Supported request body styles are:

- chunked transfer encoding
- fixed `Content-Length`
- no body

Behavior after header parsing:

- no body:
  request completion is recorded internally
- `Content-Length` body:
  exactly that many bytes are forwarded upstream
- chunked body:
  chunk framing is removed and chunk payload is forwarded upstream

Trailer blocks are consumed internally.

In single mode, request-body completion is remembered internally and response bytes may continue to flow downstream on the service association. Completing the request body does not close either lifetime.

### Split HTTP/1.1 mode

With `http1-mode = "split"`, `HttpServer` treats incoming HTTP/1.1 connections as transport halves:

- upload request: its request body is decoded and forwarded upstream
- download request: it receives the response body as a chunked HTTP/1.1 response

The server pairs both halves by the configured identifier and direction metadata, then creates one normal Waterwall line toward the next node. `HttpClient` supplies a fresh 128-bit CSPRNG pairing ID made from two `fastRand64()` values (16 bytes from the thread's ChaCha20 stream) and formatted as 32 lowercase hexadecimal characters. The ID is ordinary routing metadata used to match the two transport halves. If the deployment needs protected transport, add TLS or another security node such as `TlsServer` or `EncryptionServer`. The download response headers may be sent before the upload half arrives, which keeps CDN/proxy download requests visibly active.

The main line inherits the upload connection's source address, peer port,
listener port, line mark and user entries, whichever half arrives first.
For example, a Router after `HttpServer` matches `source-port` against the
upload listener port even if the download used a different port.

When the separate upload body ends, split mode propagates upstream `Finish` on the logical main line. This is the only HTTP body-end that is used as a Waterwall lifecycle signal.

Example:

```json
{
  "http-version": 1,
  "http1-mode": "split",
  "path": "/tunnel",
  "split": {
    "upload-method": "POST",
    "download-method": "GET",
    "id-placement": "query",
    "id-name": "sid",
    "direction-name": "part",
    "token": "shared-edge-token",
    "token-placement": "header",
    "token-name": "X-Tunnel-Token"
  },
  "headers": {
    "Cache-Control": "no-store"
  }
}
```

For path-template pairing:

```json
{
  "http-version": 1,
  "http1-mode": "split",
  "split": {
    "upload-path": "/u/{id}",
    "download-path": "/d/{id}/{cache}",
    "id-placement": "path"
  }
}
```

### WebSocket handling

Incoming WebSocket data frames are decoded progressively in both HTTP/1.1 and HTTP/2. Ping, Pong and Close bodies remain complete control events with a maximum of 125 bytes. Unsupported frame lengths are rejected from the header before waiting for body bytes.

When `websocket` mode is enabled:

- HTTP/1.1 returns `101 Switching Protocols`
- HTTP/2 returns `:status = 200`
- WebSocket text, binary, and continuation frames are forwarded upstream as plain payload bytes
- client masking is validated and removed internally
- ping and pong are handled internally
- close frames are converted into Waterwall `Finish`
- HTTP/1.1 requests carrying a body keep their original framing even if they request an upgrade

On a peer WebSocket Close over HTTP/2, `HttpServer` detaches the service
and queues its notification before replying. The Close reply consumes DATA
credit. If the peer's window allows only part of the frame, `HttpServer`
waits for `WINDOW_UPDATE` within `close-drain-timeout-ms`. The last DATA
frame carries both the end of the reply and the `END_STREAM` flag.

### HTTP/1.1 response handling

For ordinary HTTP/1.1 responses, `HttpServer` emits the following fields.

- a status line using the configured `status`
- `Connection: close`
- `Transfer-Encoding: chunked`

So downstream response payload from the next tunnel is always turned into chunked HTTP/1.1 response body data.

When the next tunnel finishes:

- headers are sent if they were not already sent
- an active response write and queued body bytes are completed in order, even when the backend finishes during a write
- the final `0\r\n\r\n` chunk is sent
- downstream `Finish` is propagated toward the previous tunnel

### Direct HTTP/2 behavior

With `http-version` set to `2` or `both`, HttpServer borrows the incoming wire line and
creates a separate owned service line before initializing the next node. The wire
owns the HTTP parser, nghttp2 session, response queues and close deadline; the
service carries decoded request bytes and backend callbacks. The two lines remain
on the same worker and preserve routing context and user identity. This adds one
line allocation, including the complete chain's aligned state, without adding a
socket, backend dial or logical user connection. HTTP/1-only and split HTTP/1
configurations retain their existing line geometry.

A backend `Finish` detaches and destroys the exact service line before returning.
The independently live wire may then finish admitted response bytes. Its final
output is scheduled after the service close unwinds, so a sibling callback cannot
reenter that close. Conversely, wire loss retires wire state immediately and
queues only the distinct service's notification. An independently received service
Finish settles that service immediately, including when a sibling notification is
pending. Refusal of the owner-local wakeup leaves pending sibling cleanup in the worker inventory
for shutdown; worker Stop drains owned services and outstanding close work.

For direct HTTP/2, `HttpServer` creates an nghttp2 server session and accepts a single request stream per line.

Current session settings include:

- `MAX_CONCURRENT_STREAMS = 1`
- the configured stream and connection receive windows for the incoming upload
- `MAX_FRAME_SIZE = 32 KiB`

Request DATA frames are forwarded upstream as plain payload while the next tunnel remains open.
Request `END_STREAM` is recorded internally and does not become upstream `Finish`; ending the request body alone does not close the Waterwall line.

Incoming HTTP/2 bytes are fed to nghttp2 in 16 KiB slices to prevent receive stalls on large buffers.
The server sends the response on the same stream. It asks the backend to pause above **1 MiB** of pending response data and resume below
**256 KiB** when the transport is ready. `http2-data-limit` caps pending bytes
and retained buffer charge independently. A partial write reduces pending bytes,
but the buffer remains charged until release. Exceeding either limit closes
the connection. The separate startup queue allows **2 MiB** of payload and
**8 MiB** of buffer charge.

`TcpListener` separately limits its retained write payload and capacity charge to 16 MiB each; exceeding either
closes the connection. Its `large-send-buffer` / `large-recv-buffer` settings affect kernel socket buffers, not these queues.

If the backend sends a greeting and closes before the request headers arrive,
`HttpServer` keeps the greeting until it can validate the request and send the
response. In `"both"` mode this wait also covers protocol detection and an
incomplete upgrade request. With no response data to send, a backend failure
before the HTTP/2 request stream opens closes the connection without waiting.

After `Finish` from the next tunnel, `HttpServer` keeps its HTTP/2 state and borrowed carrier line available while
accepted response bytes wait for flow-control credit. It still processes HTTP/2 control frames such as
WINDOW_UPDATE, but discards later request-body data, including body events already decoded into its local queue.
If the service paused carrier reads, including before an h2c upgrade, HttpServer arms the close deadline and
resumes the carrier so it can read WINDOW_UPDATE. It sends no more callbacks toward the finished next tunnel.
Once response DATA and `END_STREAM` have been handed
to the previous tunnel, it releases HTTP state and finishes that direction. Handing bytes to the transport is not
confirmation that the client received them.

If the carrier closes first, the pending response is canceled and HTTP state and queued buffers are released.
Peer stream cancellation also aborts the pending response; the node does not wait to finish a canceled stream.
Wire Finish also clears its state immediately when it arrives inside a final-byte callback.
The suspended output frame retains allocation storage only and stops when the callback returns.

`close-drain-timeout-ms` bounds this wait. The deadline starts when the backend finishes or the peer initiates
a WebSocket Close over HTTP/2, whichever comes first. Incoming traffic, WINDOW_UPDATE and
partial response progress do not extend it. If response DATA and END_STREAM have not reached the previous tunnel
by expiry, the node discards the remaining response, frees its HTTP state and finishes only the still-live carrier
direction. It never sends another callback toward the finished backend. Completion, carrier closure and stream
cancellation cancel the timer; process shutdown also aborts the wait instead of waiting for the deadline.
HTTP/1.1-only configurations, including split mode, have no such wait.
Once the protocol is known, only HTTP/2 responses need flow-control credit.
The `http2-data-limit` setting and transport idle timeout apply independently of the drain deadline.
The deadline covers HTTP response work up to handoff or expiry. In either case `HttpServer` sends `Finish` to the
live carrier. A TCP adapter applies its own close policy to writes it already accepted. Eligible ordinary sockets
on Linux linger by default.

Response headers are generated internally from the configured `status`, `content-type`, and `headers`.

Extra streams can be rejected with `RST_STREAM REFUSED_STREAM`.

### `h2c` upgrade behavior

When `http-version` is `both` and `upgrade` is enabled, the server can accept a valid HTTP/1.1 upgrade request.

For default `h2c`, the current code requires these pieces together:

- `Connection: Upgrade`
- `Connection: HTTP2-Settings`
- `Upgrade: h2c`
- `HTTP2-Settings: ...`

If present:

- the tunnel sends the HTTP/1.1 switching-protocols response
- decodes the peer's `HTTP2-Settings`
- upgrades nghttp2 state
- leaves stream `1` as the original upgraded request and waits for the client's single post-upgrade HTTP/2 tunnel stream

If the server declines a bodyless Upgrade request, it closes the connection.
The client is waiting for `101` and the backend may be waiting for an upload.
An Upgrade request that already carries a body stays on ordinary HTTP/1.1 framing.

If `upgrade-protocol` is set to a non-`h2c` value instead:

- the tunnel validates that custom `Upgrade:` token
- validates any configured `upgrade-request-headers`
- sends `101 Switching Protocols`
- adds any configured `upgrade-response-headers`
- then forwards bytes bidirectionally without further HTTP body framing

After the complete `101` response and admitted raw tails have been delivered, the
H2-capable server keeps its wire/service association and relays raw bytes without
further HTTP body framing. This boundary cannot permanently bypass itself because
its two lines have independent lifetimes. Reentrant raw payload stays in FIFO order;
each directional queue is limited to 2 MiB of allocation charge and 1,024 buffers,
and overflow closes the association. Pause/Resume retains its exact wire/service
mapping and does not postpone ready output. HTTP body, HTTP/2, WebSocket and split
modes remain active for their framing or line-ownership duties.

## Implementation details

### Detailed Behavior

#### Lifecycle behavior

On upstream `Init`, `HttpServer`:

- allocates per-line HTTP state
- selects same-line HTTP/1-only or independent wire/service geometry
- initializes the next tunnel on the exact service line for H2-capable configurations
- chooses its runtime protocol according to `http-version`

The runtime protocol rules are:

- HTTP/1.1 mode:
  treat all traffic as HTTP/1.1
- HTTP/2 mode:
  initialize nghttp2 server state immediately
- both mode:
  wait for a complete HTTP/2 preface while the bytes match its prefix. A mismatch selects HTTP/1.1.

In `websocket` mode:

- HTTP/1.1 expects the normal WebSocket upgrade request
- direct HTTP/2 expects extended `CONNECT` with `:protocol = websocket`
- the HTTP/1.1 `Upgrade: h2c` path is not used as the WebSocket handshake

#### Data ownership at tunnel boundaries

`HttpServer` forwards only request and response bodies across tunnel boundaries.

That means:

- request headers are not sent to the next tunnel
- response headers are not expected from the next tunnel
- lifecycle events are used to mark end-of-request and end-of-response

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagBlocksSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `16` bytes |

Split waiting uploads close strictly above `131070 * max(1, ceil(L / 32768))` bytes, using the line pool's independent waiting-budget basis `L` (64 KiB in S1/S2, 1 MiB in higher profiles). Header parsing and available pairing run first; coalesced body bytes do not count toward the header limit. `no-split-upload-buffering-limit` remains the explicit bypass. The threshold is 262,140 bytes in S1/S2 and 4,194,240 bytes in higher profiles.
