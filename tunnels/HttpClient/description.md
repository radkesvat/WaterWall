<!--
Documentation version: 155
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/HttpClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/HttpClient.mdx, and all files must keep the same documentation version.
-->

# HttpClient Node

## Overview

`HttpClient` is a stream tunnel that wraps Waterwall payload into an HTTP request on the upstream side and unwraps the HTTP response body on the downstream side.

It can speak HTTP/1.1, direct HTTP/2, or start as HTTP/1.1 and upgrade to `h2c`.

When `websocket` mode is enabled, the tunnel uses HTTP only for the opening handshake and then carries Waterwall payload as WebSocket binary frames.

This node only formats HTTP. It does not create TLS by itself, so if you really want HTTPS on the wire you normally place `TlsClient` after it.

### What It Does

- Builds an HTTP request from tunnel configuration.
- Sends request headers during `Init`.
- Encodes upstream payload as HTTP request body.
- Decodes downstream HTTP response framing and forwards only the response body.
- Can switch to WebSocket framing after a successful HTTP handshake.
- Supports HTTP/1.1 chunked transfer for request bodies.
- Supports a single HTTP/2 stream per Waterwall line.
- Can attempt HTTP/1.1 to HTTP/2 cleartext upgrade with `Upgrade: h2c`.

This tunnel consumes HTTP headers internally. The previous tunnel sees body payload and lifecycle events, not raw HTTP header blocks.

## Typical placement

A common layout is:

- some payload-producing tunnel
- `HttpClient`
- optional `TlsClient`
- `TcpConnector`

Examples:

- cleartext HTTP: `SomeTunnel -> HttpClient -> TcpConnector`
- HTTPS-like transport: `SomeTunnel -> HttpClient -> TlsClient -> TcpConnector`

### Matching HttpClient To TlsClient ALPN

When `TlsClient` follows `HttpClient`, the configured HTTP version and the protocols offered through TLS ALPN must
agree. `HttpClient` selects its wire protocol from `http-version`; it does not receive the server's negotiated ALPN from
`TlsClient` and cannot switch modes after the TLS handshake. The user is responsible for keeping both nodes consistent.

Use these pairings when you need a deterministic one-protocol offer:

- HTTP/1.1, HTTP/1.1 split mode, or classic WebSocket Upgrade: configure `HttpClient` for HTTP/1.1 and configure
  `TlsClient` with only `"alpns": ["http/1.1"]`.
- Direct HTTP/2, including WebSocket over HTTP/2 extended `CONNECT`: configure `HttpClient` for HTTP/2 and configure
  `TlsClient` with only `"alpns": ["h2"]`.

For WebSocket over HTTP/2, use `"http-version": 2` together with `"websocket": true`. This selects the extended
`CONNECT` path. Use HTTP/1.1 instead only when the peer expects the classic `GET`/`101 Switching Protocols` upgrade.

Offering both `h2` and `http/1.1` in `TlsClient` is valid, commonly used, and closer to Chrome's default ClientHello.
When using that offer, the user must know which protocol the target server will select and configure this `HttpClient`
for that version. For example, an ordinary Cloudflare-proxied HTTPS hostname with HTTP/2 enabled selects `h2` when it is
offered, so `HttpClient` should use HTTP/2. If the target's choice is unknown or can vary, offer only the protocol that
matches `HttpClient`.

`http-version: "both"` and its aliases choose the opening protocol from the node settings.
Choose an explicit version when `TlsClient` follows this node. Its negotiated ALPN cannot change that choice.

**Cloudflare caution (as of July 2026):** The `h2` assumption above applies to ordinary HTTPS, not WebSocket.
Cloudflare's currently documented proxied WebSocket behavior does not support HTTP/2 WebSocket extended `CONNECT`
(RFC 8441). For Cloudflare WebSocket, configure `HttpClient` for HTTP/1.1 WebSocket Upgrade and configure the following
`TlsClient` with only `"alpns": ["http/1.1"]`. Offering both makes Cloudflare select `h2`: an HTTP/1.1 `HttpClient`
would then mismatch the negotiated protocol, while an HTTP/2 `HttpClient` would enter the unsupported extended `CONNECT`
path. Re-check Cloudflare's current capabilities before depending on either behavior, because provider settings and
support can change.

## Minimal practical example

Node fragment; define the referenced neighbors and peers in the same deployment.

This HTTP/1.1 node fragment pairs with HttpServer using the same host, path and method. Define `tls-or-transport-node`; for the shown HTTPS scheme it must supply TLS, with `http/1.1` ALPN, before the transport. These nodes carry tunnel payload and do not implement a general HTTP forward proxy.

```json
{
  "name": "http-client",
  "type": "HttpClient",
  "settings": {
    "host": "example.com",
    "path": "/api/upload",
    "scheme": "https",
    "port": 443,
    "method": "POST",
    "http-version": 1
  },
  "next": "tls-or-transport-node"
}
```

See [Configuration](#configuration) for defaults and conditional requirements and [Usage and troubleshooting](#usage-and-troubleshooting) for complete examples and operational limits.

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"HttpClient"`.

#### `settings`

- `host` `(string)`
  Required nonempty request host name. The value including any port must fit in 511 bytes.

  This value is used for:
  - the HTTP `Host` header in HTTP/1.1
  - the `:authority` pseudo-header in HTTP/2

### Optional `settings` Fields

#### Protocol choice

- `http-version` `(number or string)`
  Selects request protocol mode.

  Omit `http-version` for direct HTTP/2. Numeric values must equal `1`, `1.1`
  or `2` (including `2.0`). Other numbers such as `1.5`, unsupported strings
  and other JSON types fail at startup.

  - HTTP/1.1 uses `"1"`, `"1.1"`, `"http1"` or `"http1.1"`
  - HTTP/2 uses `"2"`, `"2.0"`, `"http2"` or `"h2"`
  - `"both"`, `"any"`, `"auto"` or `"1.1+2"` select the opening protocol from the upgrade settings

#### HTTP metadata

- `path` `(string)`
  Request path.
  Default: `"/"`

- `scheme` `(string)`
  Request scheme used in HTTP metadata.
  Default: `"https"`

  Current implementation note:
  this does not enable TLS by itself. It only affects HTTP metadata and the default port selection.

- `port` `(integer)`
  Integer from `1` through `65535`. Only the scheme's default port is omitted. For example, HTTPS on port 80 sends `example.com:80`.

  Default:
  - `443` when `scheme` is `https`
  - `80` otherwise

- `method` `(string)`
  HTTP method.
  Default: `"POST"`

  It must be one of Waterwall's built-in HTTP methods such as:
  - `GET`
  - `POST`
  - `PUT`
  - `PATCH`
  - `DELETE`

  A `HEAD` response cannot carry tunnel data. Only the upload half of a split
  connection can use `HEAD`.

  For HTTP body transport, `HttpClient` rejects `method: "CONNECT"` at startup
  when using direct HTTP/2 or upgrading to `h2c`. Ordinary HTTP/2 CONNECT omits
  the path and scheme that this transport sends. Use `POST` on both nodes.
  The client accepts `CONNECT` for HTTP/1.1 and custom raw upgrades, but an
  `HttpServer` set to `"both"` still accepts direct HTTP/2 and rejects that method.

  In `websocket` mode this field is ignored:
  - HTTP/1.1 WebSocket uses `GET`
  - HTTP/2 WebSocket uses extended `CONNECT`

- `user-agent` `(string)`
  HTTP `User-Agent` header value.
  Default: `"WaterWall/1.x"`

- `content-type` `(string)`
  Optional content type to emit automatically.

  It is matched against Waterwall's internal content-type table.
  Common accepted examples include:
  - `application/json`
  - `text/plain`
  - `application/octet-stream`
  - `multipart/form-data`

  Content types match the complete media type, so `font/woff2` remains distinct from `font/woff`.

- `headers` `(object)`
  Extra request headers.

  Each key is the header name and each value must be a string.
  Set `Accept` in `headers` to choose the response media types. Header names
  are case-insensitive. On HTTP/1.1, the corresponding `upload-headers`,
  `download-headers` or `upgrade-request-headers` value overrides the top-level
  value for that request. HTTP/1.1 defaults to `*/*`. HTTP/2 sends `Accept`
  only when configured in `headers`, including on the tunnel stream after h2c.

  HTTP/2 includes all eligible string headers. It skips pseudo-headers such as `:status` and connection-specific fields such as `Upgrade`.

#### Upgrade and WebSocket

- `upgrade` `(boolean)`
  Only meaningful when `http-version` is `both`.

  With `upgrade: true`, the tunnel starts with an HTTP/1.1 upgrade request. With `upgrade: false`, it uses direct HTTP/2, including for WebSocket.

  Default upgrade protocol:
  - `Connection: Upgrade, HTTP2-Settings`
  - `Upgrade: h2c`
  - `HTTP2-Settings: ...`

  Default:
  - `true` when `http-version` is `both`
  - `false` otherwise

- `upgrade-protocol` `(string)`
  Optional HTTP/1.1 upgrade protocol token to request instead of the default `h2c`.

  When this is set to a value other than `h2c`:
  - the opening request uses `Connection: Upgrade`
  - the opening request uses `Upgrade: <your-token>`
  - after a successful `101`, the tunnel switches to raw bidirectional byte forwarding

- `upgrade-request-headers` `(object)`
  Optional extra headers to include only on the HTTP/1.1 upgrade request.

- `upgrade-response-headers` `(object)`
  Optional required headers that must appear in the HTTP/1.1 `101` response before the upgrade is accepted.

- `websocket` `(boolean)`
  Enables WebSocket mode.
  Default: `false`

  When enabled:
  - upstream payload buffers are sent as WebSocket binary frames
  - downstream WebSocket frames are unwrapped and forwarded as plain payload
  - upstream `Finish` sends a WebSocket close frame before the real Waterwall finish

- `websocket-origin` `(string)`
  Optional `Origin` header for the WebSocket opening handshake.

- `websocket-subprotocol` `(string)`
  One requested WebSocket subprotocol. The server must return the entire value with the same capitalization.

- `websocket-extensions` `(string)`
  Optional `Sec-WebSocket-Extensions` header to send.

  Current limitation:
  `HttpClient` does not implement WebSocket extensions internally. If the peer negotiates any extension in the handshake response, the connection is rejected.

#### Split requests

- `http1-mode` `(string)`
  Selects the HTTP/1.1 transport shape.

  Supported values:
  - `"single"`: the existing behavior, one HTTP/1.1 connection with chunked request and response bodies
  - `"split"`: two HTTP/1.1 connections, one upload request and one download request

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
  - `upload-headers` / `download-headers`: extra per-half request headers
  - `id-placement`: `"query"`, `"header"`, `"cookie"`, or `"path"`; default `"query"`
  - `id-name`: default `"wwid"`
  - `direction-placement`: `"query"`, `"header"`, `"cookie"`, or `"path"`; default `"query"`
  - `direction-name`: default `"wwdir"`
  - `upload-value` / `download-value`: default `"upload"` / `"download"`
  - `cache-bypass`: default `true`
  - `cache-bypass-name`: default `"wwcb"`
  - `token`, `token-placement`, `token-name`: optional shared token metadata

  Path templates accept `{id}`, `{direction}`, `{cache}` and `{token}` in any order.
  For each field placed in the path, include its placeholder before `?` in both
  templates. For example, `/ww/{direction}/{id}.bin` puts the direction first
  and keeps the literal `.bin` suffix. Values are inserted without URL encoding.

#### HTTP/2 flow control

| Field | Default in bytes | Description |
|---|---|---|
| `http2-stream-window` | `6291456` | Initial receive window for response DATA on the stream. |
| `http2-connection-window` | `15728640` | Receive window for response DATA across the connection. |
| `http2-data-limit` | `16777216` | Limit applied separately to queued request DATA and its retained buffer charge. |

Use integer byte counts from `65535` through `2147483647` for each window and
`2097152` through `2147483647` for the queue limit. DATA needs credit in both
windows. If either runs out, the sender waits for more credit. The queue limit
applies to data held at one time, so transfers may exceed it in total.

#### Closing and diagnostics

- `stay-alive` `(boolean)`
  Keeps an established HTTP/2 session open after application `Finish` and successful handoff of the final `END_STREAM`. Default `false`.

- `verbose` `(boolean)`
  Enables extra debug logging for protocol selection, handshakes, and framing flow.
  Default: `false`

  Rejections and protocol errors are still logged even when this is `false`.

## Usage and troubleshooting

### Configuration Example

```json
{
  "name": "http-client",
  "type": "HttpClient",
  "settings": {
    "host": "example.com",
    "path": "/api/upload",
    "scheme": "https",
    "port": 443,
    "method": "POST",
    "user-agent": "WaterWall/2.0",
    "http-version": 2,
    "content-type": "application/json",
    "headers": {
      "x-client-name": "waterwall",
      "x-mode": "demo"
    }
  },
  "next": "tls-or-transport-node"
}
```

### Notes And Caveats

- `HttpClient` does not provide encryption. Pair it with `TlsClient` if you need TLS on the wire.
- When paired with `TlsClient`, match `http-version` to the protocol the target is known to select from `alpns`. If that
  selection is unknown or variable, offer a single protocol; negotiated ALPN is not reported back to `HttpClient`.
- Response headers and status are not exposed to the previous tunnel. Only body payload and finish events are forwarded.
- HTTP/1.1 skips headers managed by the client, including `Host`, `Content-Length` and `Transfer-Encoding`.
- In HTTP/2 mode, extra headers whose names start with `:` are ignored.
- In WebSocket mode, handshake-critical headers are generated by the tunnel and conflicting duplicates from `headers` are ignored.
- Automatic `Content-Type` emission only works for content types recognized by Waterwall's internal table. For custom values, add the header manually in `headers`.
- Current implementation is single-stream per line, not a general multi-stream HTTP/2 multiplexer.

## Advanced behavior

### Split HTTP/1.1 mode

With `http1-mode = "split"`, `HttpClient` creates two upstream transport lines for each Waterwall line:

- upload line: sends request body chunks to the server
- download line: sends a bodyless request and receives response body chunks

Both connections inherit the application's source address, peer port, listener
port and user entries. Each starts with its own TCP destination and no line mark.
`HttpClient` prepares both connections and checks for early closure before
sending the upload header, download header and queued upload data in order.
The connections can arrive at the server in either order. The application can
pause and resume the download independently of the upload. Waiting upload data can pause
the application until the queue drains, delivery settles and transport pressure clears.
If the application closes while body bytes await the opening headers,
finish both headers first. The upload sends those bytes and the terminal
chunk before companion close. An idle application can cancel an incomplete opening.

For each main line, `HttpClient` generates a fresh 128-bit CSPRNG pairing identifier from two `fastRand64()` values (16 bytes from the thread's ChaCha20 stream), formatted as exactly 32 lowercase hexadecimal characters.

The two HTTP requests carry the same generated identifier plus a direction marker. The identifier is ordinary routing metadata used to match the two transport halves at the server. If the deployment needs protected transport, add TLS or another security node such as `TlsClient` or `EncryptionClient`. By default these are query parameters, for example:

```json
{
  "http-version": 1,
  "http1-mode": "split",
  "host": "cdn.example",
  "path": "/tunnel",
  "split": {
    "upload-method": "POST",
    "download-method": "GET",
    "id-placement": "query",
    "id-name": "sid",
    "direction-name": "part",
    "cache-bypass": true,
    "upload-headers": {
      "Cache-Control": "no-store"
    },
    "download-headers": {
      "Accept": "application/octet-stream"
    }
  }
}
```

For path-based IDs:

```json
{
  "http-version": 1,
  "http1-mode": "split",
  "host": "cdn.example",
  "split": {
    "upload-path": "/u/{id}",
    "download-path": "/d/{id}/{cache}",
    "id-placement": "path"
  }
}
```

### HTTP/1.1 request body behavior

Upgrade requests carry no body. Ordinary HTTP/1.1 requests with a body use chunked transfer encoding.

- request headers include `Transfer-Encoding: chunked`
- each upstream payload buffer becomes one or more complete chunks, each with at most 16,372 body bytes
- each chunk's size prefix, body and trailing CRLF are handed to the next node together; an empty payload emits nothing
- once the full header goes out, upstream `Finish` sends the rest of the accepted body in order, then one final `0\r\n\r\n` chunk
- response body bytes may arrive before that final chunk, so HTTP/1.1 request and response bodies can stream concurrently on the same connection

On a direct connection, an application close during header output waits
behind the complete request header and previously submitted body bytes.
A transport failure can cancel the upload.

Completing a framed response body is recorded internally. The Waterwall line remains open until the transport closes.

If the remote HTTP peer keeps the transport open after completing the response, for example with HTTP keep-alive, the Waterwall line also remains open until the peer closes it or the downstream transport's configured idle timeout expires. The matching Waterwall `HttpServer` normally closes after its single tunneled response.

With `http-version: "both"` and `upgrade: true`, an accepted upgrade determines how the client sends queued data.

- if the server accepts `h2c`, Waterwall cancels the original upgraded stream `1`, opens one fresh HTTP/2 tunnel stream, and flushes any payload buffered while waiting for `101` on that tunnel stream
- if a custom `upgrade-protocol` is accepted with `101`, the tunnel switches to raw bidirectional byte forwarding after the HTTP headers
- after the custom-upgrade opening request and retained bytes in both directions are submitted, the tunnel clears HTTP state and stays attached as a transparent forwarder. The worker delivers queued input in order after the last receive slice. The line budget covers queued and retained raw bytes

The implementation uses `required_padding_left = 16` so HTTP/1.1 chunks and small tunnel frames can prepend protocol bytes efficiently with `sbufShiftLeft()` when possible. HTTP/2 DATA is emitted through nghttp2, not hand-packed into caller buffers.

### WebSocket behavior

Incoming WebSocket data frames are decoded progressively in both HTTP/1.1 and HTTP/2. Ping, Pong and Close bodies remain complete control events with a maximum of 125 bytes. Unsupported frame lengths are rejected from the header before waiting for body bytes.

When `websocket` mode is enabled:

- HTTP/1.1 expects `101 Switching Protocols`
- HTTP/2 expects `:status = 200` on an extended `CONNECT`
- Waterwall payload is carried as WebSocket binary frames
- incoming text, binary, and continuation frames are forwarded as plain payload bytes
- ping and pong are handled internally
- close frames are consumed internally and converted to Waterwall `Finish`

Both HTTP versions skip interim responses such as `103 Early Hints` and reject
negotiated WebSocket extensions. If the HTTP/1.1 `101` or successful HTTP/2
CONNECT response arrives with a Close frame, `HttpClient` replies with Close
and discards queued application bytes. It sends no application frames after Close.

On an established HTTP/1.1 WebSocket, an application `Finish` sends accepted
frames in order before Close. On HTTP/2, a peer Close releases the application
while the carrier waits for credit to send a masked Close reply. Its last DATA
frame carries `END_STREAM`. A peer Close ends the carrier even with
`stay-alive` enabled.

### HTTP/2 behavior

For HTTP/2, `HttpClient` uses nghttp2 and opens a single request stream per Waterwall line.

The default HTTP/2 framing profile follows the pinned Chrome 154 desktop reference.

- `HEADER_TABLE_SIZE = 65,536`
- `ENABLE_PUSH = 0`
- `INITIAL_WINDOW_SIZE = 6 MiB`
- `MAX_HEADER_LIST_SIZE = 262,144`
- the default 16 KiB receive-frame limit remains in effect
- the connection receive window defaults to 15 MiB

WebSocket mode additionally advertises `ENABLE_CONNECT_PROTOCOL = 1`. The same SETTINGS values are used for `h2c` upgrade. The one-request-stream design remains enforced by the node; it does not depend on advertising a concurrent-stream limit.

For direct HTTP/2, the preface, SETTINGS and any initial connection WINDOW_UPDATE are handed upstream together before separate request HEADERS. Startup does not wait for a timer or application payload.

Outgoing DATA carries at most 16,375 body bytes, so its nine-byte HTTP/2 header and payload fit within a 16 KiB TLS plaintext record when `TlsClient` follows directly. Peer flow-control credit and available payload can produce smaller frames. Receive-frame limits describe what the peer may send; they are not an outgoing DATA target.

These framing choices reduce specific visible record-boundary differences. They do not emulate browser request contents, connection pooling or concurrent HTTP/2 streams, and configured TLS padding or other intervening transforms may change the final wire records.

Incoming HTTP/2 bytes are fed to nghttp2 in 16 KiB slices. This is intentionally smaller than 32 KiB so large Waterwall
buffers cannot trigger old nghttp2 receive-side stalls observed with oversized `nghttp2_session_mem_recv2()` calls.

A server can send a complete response and then reset the stream with
`NO_ERROR` to stop the upload. `HttpClient` delivers that completed response
to the open application before closing. A response `END_STREAM` alone
allows the upload to continue.

For an ordinary upload, credit for exactly the remaining body is enough.
If the last body byte already used the available credit when the application
finishes, the client can end the stream with an empty trailing HEADERS block.

By default HTTP/2, h2c and HTTP/2 WebSocket use one normal line for the
application and the wire. An application `Finish` waits behind earlier
input. `HttpClient` sends accepted bytes in order before any WebSocket
Close and HTTP/2 `END_STREAM`. It keeps reading `WINDOW_UPDATE` and other
control frames and discards response bodies once the application closes.

The first line close starts the WaterWall closing deadline, including
time spent waiting for input delivery or negotiation. The instance
setting `misc.line-close-timeout-ms` overrides the profile default for
all normal lines. Extra credit, traffic and upload progress never extend
it. Expiry, stream cancellation, transport loss or shutdown can abort
the upload before a successful ending.

During shutdown, the owner loop determines when new HTTP/2 carriers and split
transports stop opening. Worker Stop settles any split closes still queued after
the originating Finish returns.

HTTP/2 pauses the application above **1 MiB** of pending upload data and resumes
below **256 KiB** when the next transport is ready. While the upload needs
more credit, the client keeps reading the transport for window updates even
if the application has paused downloads. `http2-data-limit` caps
pending bytes and retained buffer charge independently. A partial write reduces
pending bytes, but the buffer remains charged until release. Exceeding either
limit closes the connection.

While h2c or WebSocket negotiation is pending, a direct HTTP/2
connection keeps early uploads in the line's input budget. A separate
`stay-alive` carrier can outlive the application. Its handshake queue
allows **2 MiB** of payload and **8 MiB** of buffer charge.

By default, handing the final HTTP/2 frames to the next node finishes the carrier. A TCP adapter then follows its
own close policy, which defaults to bounded linger for eligible ordinary sockets on Linux.
With `"stay-alive": true`, an independent HTTP/2 session can outlive
the application. An unfinished upload has **30 seconds** from application
detachment to finish handing off its final bytes, independent of the
instance closing timeout. Success stops that timer and keeps the session
open. A peer WebSocket Close ends even a retained session.
This models the HTTP/2 session that Chrome can keep after a tab closes. `HttpClient` still answers peer `PING` frames and
discards any remaining response body. Each later application connection gets a new session.
Placing `MuxClient` before `HttpClient` lets its children share one HTTP/2 stream while the mux parent is open.

The peer can close the retained session. A transport error, transport idle timeout, or WaterWall shutdown also releases it.
`TcpConnector` expires after about 600 seconds of inactivity. Traffic such as `PING` refreshes that timeout.
In plain HTTP/2 mode, `HttpServer` records the request’s `END_STREAM`. WaterWall propagates `Finish` to the backend when the carrier closes.
A backend that reads until EOF can therefore wait until timeout. A backend that finishes first still triggers a carrier close after the response.

### Upgrade behavior

With `http-version: "both"` and `upgrade: true`, the following rules apply outside WebSocket mode.

- the tunnel begins with HTTP/1.1
- the request advertises either `Upgrade: h2c` or the configured `upgrade-protocol`
- upstream request payload is buffered until the protocol choice is known

For a successful upgrade, the `Upgrade` token determines the next step.

- `101 Switching Protocols` with `Upgrade: h2c`
  the tunnel creates an nghttp2 session, applies the advertised `HTTP2-Settings`, cancels stream `1` because it represents the original HTTP/1.1 upgrade request, submits one fresh HTTP/2 tunnel request, and continues as HTTP/2 on that stream

- `101 Switching Protocols` with a configured non-`h2c` `upgrade-protocol`
  the tunnel stops doing HTTP body framing and continues as raw bidirectional byte forwarding

If the server declines an `h2c` or custom upgrade with a final response other than
`101`, `HttpClient` closes the connection and releases queued bytes. The opening
request has no body. The client never retries it automatically. For a peer that
only accepts ordinary HTTP/1.1, set `http-version` to `1`.

Unexpected `101` replies are treated as errors.

During an HTTP/1.1 WebSocket or custom upgrade, uploads wait for the
opening reply. By default both directions share 8,128 KiB for queued
and retained input buffers and their records. WaterWall reserves another 64 KiB
on that line for its control records. After acceptance, uploads and a
waiting `Finish` proceed in order as transport pressure permits.
A failed opening cancels waiting data. Split connections retain separate
upload and download transports.

### Downstream response handling

Incoming chunk bodies are forwarded as bytes arrive, without waiting for the complete chunk. Chunk-size lines are limited to 1 KiB including extensions and CRLF; trailers are limited to 16 KiB in total including their terminators. Initial HTTP headers remain limited to 64 KiB. Invalid framing or an exceeded limit closes the affected connection. A body prefix may already have been forwarded when a malformed later chunk terminator is detected.

For HTTP/1.1 responses, `HttpClient` parses headers internally and then forwards only the response body.

Supported response body modes are:

- chunked transfer encoding
- fixed `Content-Length`
- body-until-close
- no body for status codes that forbid one

Special cases handled in the code:

- interim responses are skipped while `101` is reserved for an expected protocol switch
- `204` and `304` are treated as bodyless
- a split upload with `HEAD` has a bodyless response

For HTTP/2 responses:

- HEADERS are consumed internally
- DATA frames are forwarded downstream as plain body payload
- response `END_STREAM` completes the response framing without canceling a still-open upload; stream reset or carrier closure closes the affected connection

## Implementation details

### Detailed Behavior

#### Lifecycle behavior

On upstream `Init`, `HttpClient`:

- allocates per-line HTTP state
- forwards upstream `Init` to the next tunnel
- immediately starts request setup based on the selected HTTP mode

The exact startup behavior is:

- HTTP/1.1 mode:
  send request headers right away
- HTTP/2 mode:
  create an nghttp2 client session, submit SETTINGS and request headers, then send the resulting frames upstream
- `both` with `upgrade: false` uses direct HTTP/2
- `both` with `upgrade: true` starts with HTTP/1.1 Upgrade and waits for `101 Switching Protocols`

In `websocket` mode:

- HTTP/1.1 sends a standard WebSocket upgrade request
- direct HTTP/2 waits for `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` and then sends an extended `CONNECT` request
- `http-version = both` plus `upgrade = true` stays on HTTP/1.1 for WebSocket, because the same opening request cannot safely be both `h2c` upgrade and WebSocket upgrade

If `TlsClient` follows this node, the WebSocket path must match the ALPN the target server will select: use HTTP/1.1 with
`["http/1.1"]`, or direct HTTP/2 with `["h2"]`. A Chrome-like offer containing both is also valid when the target's
selection is known and stable, but this tunnel must be configured for that known result because it cannot observe the
TLS server's selection. Cloudflare WebSocket is the exception described above and must be forced to HTTP/1.1.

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
