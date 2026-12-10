<!--
Documentation version: 157
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/TlsServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/TlsServer.mdx, and all files must keep the same documentation version.
-->

# TlsServer Node

## Overview

`TlsServer` is a server-side TLS wrapper built on OpenSSL.

It accepts encrypted TLS bytes from the previous node, performs a real TLS server handshake, decrypts application data, and forwards the resulting cleartext to the next node. In the other direction, it takes cleartext payload from the next node, encrypts it into TLS records, and sends those records back to the previous node.

This tunnel is meant to behave like a basic nginx `stream` TLS server, not like nginx `http`. It does not know anything about HTTP, HTTP/2, or any application protocol placed after it in the chain.

### What It Does

- Creates one TLS server session per Waterwall line.
- Performs a real OpenSSL server handshake.
- Decrypts upstream TLS records into cleartext for the next node.
- Encrypts downstream cleartext into TLS records for the previous node.
- Optionally rejects handshakes by exact SNI match.
- Optionally selects ALPN from a configured server-preference list.
- Optionally sends non-TLS first bytes to a fallback node instead of returning TLS failure behavior.
- Supports nginx-like stock defaults for protocol versions, ciphers, tickets, timeout, and soft-off session cache behavior.

## Typical placement

A common layout is:

- `TcpListener`
- `TlsServer`
- some cleartext protocol tunnel or service tunnel

Example:

- `TcpListener -> TlsServer -> HttpServer`

That arrangement lets:

- `TcpListener` accept TCP connections
- `TlsServer` terminate TLS
- `HttpServer` receive plain HTTP bytes

## Minimal practical example

Node fragment; define the referenced neighbors and peers in the same deployment.

Replace the PEM paths with the server certificate chain and private key, and define `http-server` for the decrypted HTTP/1.1 stream. A listener must feed TLS bytes into this node. The client must trust the certificate and use its name.

```json
{
  "name": "tls-server",
  "type": "TlsServer",
  "settings": {
    "cert-file": "/etc/waterwall/fullchain.pem",
    "key-file": "/etc/waterwall/privkey.pem",
    "select-alpns": [
      "http/1.1"
    ]
  },
  "next": "http-server"
}
```

See [Configuration](#configuration) for defaults and conditional requirements and [Usage and troubleshooting](#usage-and-troubleshooting) for complete examples and operational limits.

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"TlsServer"`.

- `next` `(string)`
  The next node that should receive decrypted cleartext.

#### `settings`

- `cert-file` `(string)`
  Path to the server certificate PEM file.

- `key-file` `(string)`
  Path to the server private key PEM file.

Both fields are required. If either one is missing or invalid, tunnel creation fails.

### Optional `settings` Fields

- `sni` `(string)`
  Optional case-insensitive exact SNI match. With fallback configured, mismatched or absent SNI routes to fallback before TLS output. Otherwise it rejects the handshake. It does not change certificates dynamically.

- `alpns` `(array of strings)`
  Deprecated alias for an ALPN selection list and server preference order. Prefer `select-alpns`.

  The array order is the server preference order. For example, `["h2", "http/1.1"]` selects `h2` when the client offers
  both values. This setting no longer acts as a handshake gate: if there is no overlap with the client offer, the TLS
  handshake continues without negotiated ALPN.

- `select-alpns` `(array of strings)`
  Optional ALPN selection list and server preference order.
  Default: `["http/1.1"]` when neither `alpns` nor `select-alpns` is configured.

  The array order is the server preference order. `TlsServer` selects the first configured value also offered by the
  client. If the client sends an ALPN extension but there is no overlap, the handshake continues without negotiated
  ALPN. If the client sends no ALPN extension, OpenSSL does not invoke the selection callback and the handshake also
  continues with no negotiated ALPN.

  `select-alpns` has three distinct modes:

  | Configuration | Behavior |
  | --- | --- |
  | omitted | Uses the default `["http/1.1"]`; selects `http/1.1` when the client offers it. |
  | `[]` | Disables ALPN selection completely. The handshake accepts valid TLS, and logs `alpn=<none>` even if the client offered ALPN values. |
  | non-empty array | Selects the first configured value also offered by the client. If nothing overlaps, the handshake continues with `alpn=<none>`. |

  This is useful with `fallback-node-name`, where ALPN selection should reduce fingerprint differences while still
  avoiding ALPN as an active rejection gate. Choose values that match the traffic your protected or fallback chain can
  plausibly answer; selecting `h2` while the selected chain behaves like HTTP/1.1 is fingerprintable. `select-alpns`
  cannot be combined with deprecated `alpns`.

  The empty-array mode intentionally preserves the old no-ALPN-selection behavior for deployments that want a generic
  TLS server which never negotiates ALPN, even when clients offer it. That can be useful when matching a non-HTTP TLS
  service, a weak-probe environment, or an intentionally minimal TLS endpoint.

  Only configure `["h2", "http/1.1"]` when the public fallback path can answer HTTP/2 and the protected proxy protocol
  is also shaped appropriately. In particular, use multiplexing in the proxy protocol when advertising `h2`; otherwise
  client activity that creates many separate TLS/HTTP/2 connections instead of sharing streams can become fingerprintable.

- `min-version` `(string)`
  Minimum TLS version.
  Default: `TLSv1.2`

- `max-version` `(string)`
  Maximum TLS version.
  Default: `TLSv1.3`

  Supported version strings in the current implementation:
  - `TLSv1`
  - `TLSv1.1`
  - `TLSv1.2`
  - `TLSv1.3`
  - `1.0`
  - `1.1`
  - `1.2`
  - `1.3`

- `ciphers` `(string)`
  OpenSSL cipher string for TLS 1.2 and earlier.
  Default: `HIGH:!aNULL:!MD5`

- `prefer-server-ciphers` `(boolean)`
  Enables server cipher preference.
  Default: `false`

- `session-timeout` `(number, seconds)`
  TLS session lifetime.
  Default: `300`

- `handshake-timeout-ms` `(number, milliseconds)`
  Hard deadline for the TLS handshake to complete after upstream `Init`.
  Default: `60000`

  Set to `0` to disable the hard handshake deadline. This is not refreshed by received bytes. It is separate from
  listener idle settings such as `TcpListener`'s `initial-idle-timeout-ms` and `active-idle-timeout-ms`.

- `session-cache` `(string)`
  Session cache mode.
  Default: `none`

  Supported values:
  - `none`
  - `off`
  - `builtin`
  - `builtin:<size>`

  `shared` is intentionally not supported by the current Waterwall implementation.

- `session-cache-size` `(number)`
  Internal OpenSSL builtin cache size in sessions.
  Default: `20480`

  This only matters when `session-cache` uses `builtin`.

- `session-tickets` `(boolean)`
  Enables or disables TLS session tickets.
  Default: `true`

- `fallback-node-name` `(string)`
  Optional node name that receives the connection when the first upstream bytes are clearly not TLS before `TlsServer`
  has committed to TLS. With `sni` configured, mismatched or absent SNI also selects this branch.

  Aliases: `fallback-node`, `fallback`

  This is useful when the same public port should behave plausibly for malformed or plaintext probes. The recommended
  fallback is usually another real TLS server, ideally nginx configured with TLS settings that closely match this
  `TlsServer`.

  `sni` can be combined with fallback to a real TLS listener. `select-alpns` and deprecated `alpns`
  are allowed with fallback because ALPN mismatch no longer rejects the TLS handshake.

- `fallback-intentional-delay-ms` `(number, milliseconds)`
  Delay applied to upstream payloads sent to the fallback branch.
  Default: `7`

  The fallback branch still receives `Init` immediately. Only payload is delayed. This small delay exists to reduce
  timing-based active-probe fingerprints where a detector compares how quickly a plaintext probe is handed to fallback.
  Set to `0` to disable the intentional delay. At delay zero, an initialized fallback with no older queued bytes or
  scheduled drain receives payload inline, including during Pause. Retained bytes drain without waiting for Resume;
  later input cannot overtake an older FIFO batch. Delayed fallback payloads are delivered in
  FIFO order and are bounded to 1 MiB logical bytes, 8 MiB buffer allocation charge and 1,024 retained buffers per line;
  close-time behavior is described in [Fallback behavior](#fallback-behavior).

  This value must be calibrated against the public behavior the fallback should resemble. The important question is
  whether the fallback branch would answer faster or slower than that behavior, not whether it is co-located or remote.
  A co-located fallback can still be too fast when the protected path normally includes an upstream round trip, such as
  proxy-like traffic fetching remote content, so a positive delay may be appropriate. A remote fallback may already carry
  enough latency, and a local-service imitation may be closer with `0`. Measure the target behavior; delay and jitter are
  mitigations, not proof of timing indistinguishability.

- `fallback-intentional-delay-jitter-ms` `(number, milliseconds)`
  Random jitter applied to delayed fallback payload scheduling.
  Default: `1`

  When `fallback-intentional-delay-ms` is non-zero, each delayed FIFO drain is scheduled in the range
  `max(0, delay - jitter)` through `delay + jitter` milliseconds. If `fallback-intentional-delay-ms` is `0`, jitter is
  ignored because no intentional delay is applied.

- `verbose` `(boolean)`
  Enables detailed TLS lifecycle debug logs.
  Default: `false`

  Handshake success logs and handshake failure/rejection reasons are still emitted without this flag.

- `tls13-record-shaping` `(object)`
  Enables the experimental sender-side TLS 1.3 record shaping described below. Absent by default.

### Experimental TLS 1.3 Record Shaping

`tls13-record-shaping` optionally pads and delays the first locally sent TLS 1.3 application records. It is disabled
when absent. It never changes received ciphertext, handshake records, alerts, empty application records, fallback bytes,
or TLS 1.2 records. Configure the local `TlsServer` and remote `TlsClient` separately when both sending directions should
be shaped.

Custom form:

```json
"tls13-record-shaping": {
  "scope": {"first-application-records": 8},
  "outcomes": [
    {
      "probability": 50,
      "padding-bytes": [100, 200],
      "delay": {"probability": 75, "ms": [10, 20]}
    },
    {"probability": 10, "padding-bytes": [400, 600]}
  ]
}
```

`padding-bytes` and `delay.ms` accept either an integer or an inclusive `[minimum, maximum]` integer range. There may be
1 through 16 outcomes; `first-application-records` is 1 through 1024, padding is 1 through 4096 bytes, and delay is 0
through 1000 milliseconds. Outcome probabilities are cumulative, mutually exclusive percentages whose sum may not exceed
100. One roll selects at most one outcome; the unused percentage is an unchanged record. An outcome's delay probability
is rolled only after that outcome is selected. Unknown keys and non-integer or out-of-range values are startup errors.
Every eligible record consumes one scope position even when its roll selects no outcome.

Only the custom `scope` plus `outcomes` form is currently accepted. The `profile` key is rejected until representative
capture, overhead, connection-success, and classifier measurements justify publishing a versioned preset.

Padding is standard zero-valued TLS 1.3 `TLSInnerPlaintext` padding and adds the selected number of bytes to ciphertext,
subject to the remaining legal TLS record capacity. Delay starts after encryption and adds up to the selected latency.
Records stay in wire order with `release_at = max(now + delay, previous_release_at)`. Queued ciphertext is bounded to 8
MiB per line, with local producer pressure set at 6 MiB and cleared at 3 MiB. The producer remains paused while
local pressure or the latest received Pause is active. A received Resume cannot release local pressure, and clearing
local pressure cannot release a received Pause. Repeated received notifications still pass through when no local hold
blocks them. Due ciphertext drains keep their existing timing and FIFO order without
waiting for Resume; Pause does not cancel the release timer. After peer `close_notify` finishes the cleartext side, `TlsServer` sends no Payload, Pause, or Resume
toward it; application bytes received later or already decrypted by an outer callback are discarded. On either peer
`close_notify` or cleartext-side finish, the pending shaping timer is canceled and already accepted server ciphertext
followed by an unpadded `close_notify` is handed downstream synchronously before `Finish`. Terminal handoff bypasses any
remaining record delay, including during advisory Pause; ordinary traffic keeps its configured shaping schedule. A
wire-side finish cancels and discards queued output and is propagated only toward cleartext. Timer allocation failure
drains immediately in order.

After the configured application-record scope is consumed, the current shaping queue first drains completely so no later
TLS record can overtake delayed ciphertext. While that ordering barrier is active, the node retains its local shaping
hold even below the normal low watermark; received Resume does not release it. At an empty queue and complete write-BIO boundary, the timer and per-line shaping
queue are released; later TLS output is forwarded directly without record parsing or shaping metadata, including during
advisory Pause. The 8 MiB limit and 6/3 MiB watermarks therefore bound only the finite active shaping window. TLS record
encryption and decryption remain active, so shaping retirement does not permanently bypass the tunnel.

Record shaping can make early sizes and timings less deterministic, but it cannot remove an inner handshake round trip,
make a burst smaller, or hide every direction and timing feature. Combine it with `MuxClient`/`MuxServer` when
multiplexing fits the deployment.

## Usage and troubleshooting

### Configuration Example

```json
{
  "name": "tls-server",
  "type": "TlsServer",
  "settings": {
    "cert-file": "/etc/waterwall/fullchain.pem",
    "key-file": "/etc/waterwall/privkey.pem",
    "min-version": "TLSv1.2",
    "max-version": "TLSv1.3",
    "ciphers": "HIGH:!aNULL:!MD5",
    "select-alpns": ["http/1.1"],
    "session-cache": "none",
    "session-tickets": true,
    "fallback-node-name": "nginx-tls-fallback",
    "fallback-intentional-delay-ms": 7,
    "fallback-intentional-delay-jitter-ms": 1,
    "verbose": false
  },
  "next": "http-server"
}
```

### Notes And Caveats

- `TlsServer` is a generic TLS tunnel, not an HTTP tunnel.
- It does not inspect or coordinate with `HttpServer`, `HttpClient`, or any other application-layer tunnel.
- `sni` selects the protected branch versus fallback when fallback is configured, and otherwise rejects mismatches. It does not select different certificates.
- If neither ALPN setting is configured, `TlsServer` defaults to HTTP/1.1-only
  `select-alpns: ["http/1.1"]`.
- To intentionally keep the old always-`alpn=<none>` behavior, configure `select-alpns: []`.
- ALPN is selection-only in `TlsServer`; it is not an access gate. No-overlap ALPN offers continue without negotiated
  ALPN.
- `alpns` is a deprecated alias. `select-alpns` is the preferred ALPN selection setting. Neither setting tells later
  tunnels what application protocol was chosen.
- `session-cache` defaults to nginx-like `none`, not builtin caching.
- fallback is selected only before ServerHello. After TLS is committed, later TLS errors stay on the TLS path and do not
  switch to fallback.

### Nginx Matching Warning

This tunnel tries to look like a basic nginx `stream` TLS server with stock settings.

If you change settings away from the defaults, the handshake may still be valid TLS but it may no longer look like stock nginx to active probes or middle-boxes.

Common examples:

- changing `ciphers`
- changing `min-version` or `max-version`
- enabling `prefer-server-ciphers`
- changing `session-cache` away from `none`
- disabling `session-tickets`
- changing ALPN selection
- adding an `sni` filter

So if your goal is wire-level similarity to default nginx, keep the defaults unless you have a specific reason to change them.

### Fallback behavior

Raw fallback replays on the borrowed input line. It preserves the source
identity and the established destination choice. A handoff with an unset,
unpinned destination transport uses TCP before the fallback branch's `Init`.

When `fallback-node-name` is set, `TlsServer` retains the initial classification prefix. When `sni` is also set, it retains the original ClientHello wire bytes until routing or TLS commitment.

With SNI routing enabled, original input is retained in compact, coalescing buffers up to 1 MiB of input per line until TLS commitment or fallback selection. Socket fragmentation and ClientHello fragmentation across TLS records are supported, and any coalesced trailing bytes are replayed in order. The existing `handshake-timeout-ms` deadline covers incomplete input; `0` disables that deadline. Exceeding the buffer limit closes the connection without selecting a branch. A ServerHello (including HelloRetryRequest) commits the TLS branch; later errors never switch it to fallback.


If OpenSSL produces a ServerHello, `TlsServer` treats the connection as real TLS, discards the saved copy, starts the
protected `next` branch, and continues the normal TLS handshake.

If the first bytes are clearly not TLS, `TlsServer` releases its TLS state and initializes the fallback node. With a
nonzero configured delay, it sends the saved bytes and later live upstream batches after that delay and jitter. At delay
zero, an initialized fallback with no older FIFO batch or scheduled drain receives payload inline, including during
Pause. Retained bytes drain in FIFO order without waiting for Resume; later input cannot overtake them. From that point onward,
payloads in both directions are passed through the fallback branch without TLS encryption or decryption.

If the first bytes look like a TLS handshake record (`16 03`), OpenSSL parses the ClientHello. With `sni` configured, mismatched or absent SNI suspends the handshake and selects fallback before TLS output. Malformed ClientHello/SNI input rejected before routing stays on the TLS error path. After an SNI fallback selection, the fallback server owns TLS negotiation and its errors.

The fallback delay is applied only to upstream payloads during normal live operation, and delayed bytes stay in a FIFO
bounded to 1 MiB logical bytes, 8 MiB buffer allocation charge and 1,024 retained buffers per line. On charge or entry
pressure, the delayed batch first coalesces into best-fit storage if that fits the limits, keeping byte order and its
scheduled delay. Downstream responses from fallback are not intentionally delayed. An upstream `Finish` does not
keep the remaining intentional delay alive: accepted queued bytes are synchronously flushed in FIFO order before fallback
`Finish`, including during advisory Pause. A close while fallback Init is still running discards the batch.
Fallback routing remains active because it selects a branch outside the ordinary `next` path. Before selecting a branch,
the latest receiver Pause is retained only for replay after that branch's Init; Resume cancels it. Once initialized,
the fallback branch receives every Pause and Resume. The protected branch combines received pressure with local
record-shaping pressure; these notifications do not gate ready output.
Delay and jitter are only mitigations; they do not prove
timing indistinguishability. Measure the deployment path and choose values that match the service being impersonated.

SNI fallback requires a real TLS listener; a plain HTTP service can produce a fingerprintable non-TLS response to a TLS ClientHello. ALPN selection does not route to fallback. Enforce access in an inner protocol such as Trojan or VLESS authentication.

Fallback only controls what happens after bytes arrive and can be classified. Idle timing before classification is still
governed by the listener in front of `TlsServer`, usually `TcpListener`. Handshake timing after `TlsServer` initializes is
controlled by `handshake-timeout-ms`, and listener idle timeouts are not a replacement for that hard handshake deadline.
If you are matching a public fallback TLS server, also match listener idle timing: either tune that server to Waterwall's
listener values or set `TcpListener`'s `initial-idle-timeout-ms` and `active-idle-timeout-ms` to values that fit the
service you are imitating.

Fallback `Est` is forwarded only if the line has not already been established. This prevents duplicate `Est` callbacks
while still allowing fallback to provide the first `Est` in chains where the protected branch would not establish until
after application data is routed.

The best fallback target is generally not a plain HTTP service. For the strongest camouflage, route fallback to a real
nginx TLS server with certificate, SNI, ALPN, cipher, session-ticket, and protocol-version behavior close to this
`TlsServer`. This lets nginx handle invalid traffic with its own public-facing behavior. In particular, when a client
sends plaintext HTTP to an nginx TLS port, nginx usually returns its recognizable HTML "plain HTTP request was sent to
HTTPS port" error page instead of only closing the connection. Forwarding pre-ServerHello probes to that kind of fallback
helps avoid a fingerprint where Waterwall closes or alerts differently from nginx.

Fallback health is also part of the public fingerprint. A down fallback, immediate connection close, generic proxy error,
mismatched headers or body, mismatched certificate behavior, or mismatched timing can all identify the deployment even if
the handoff logic is correct.

### SNI routing with a real TLS fallback

Nginx distinguishes two kinds of unexpected public inputs on an HTTPS listener:

1. **Plaintext HTTP on the HTTPS port**: Nginx classifies a regular request sent to an HTTPS port with internal status 497. Without `error_page` customization, its stock response is normally the recognizable outward 400 HTML page ("The plain HTTP request was sent to HTTPS port"). `TlsServer`'s `fallback-node-name` handles this by forwarding non-TLS bytes to a fallback connector before TLS commitment. See nginx's [SSL error processing](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#errors).
2. **TLS ClientHello with unknown or mismatched SNI**: A connection begins in nginx's default-server context and, without an SNI match, ordinarily completes the TLS handshake using that context's certificate and settings. A default server can instead reject these handshakes explicitly with [`ssl_reject_handshake on`](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_reject_handshake). See nginx's [virtual-server selection](https://nginx.org/en/docs/http/server_names.html#virtual_server_selection).

With both `sni` and `fallback-node-name`, `TlsServer` routes mismatched or absent visible SNI directly to the fallback before emitting TLS output. Matching SNI continues through the protected `next` branch. No `SniffRouter` is required for this single-name route. Without fallback, `sni` remains a strict handshake rejection filter.

```text
TcpListener :443 -> TlsServer (sni: protected.example.com)
                      |-- next -> protected backend
                      `-- fallback-node-name -> TcpConnector -> real nginx HTTPS listener
```

Configure the TLS node with:

```json
{
  "name": "tls-server",
  "type": "TlsServer",
  "settings": {
    "cert-file": "server.crt",
    "key-file": "server.key",
    "sni": "protected.example.com",
    "fallback-node-name": "nginx-fallback-connector"
  },
  "next": "protected-backend"
}
```

The connector must point to a real TLS listener: fallback receives the original TLS wire bytes, not decrypted HTTP. Visible outer SNI is used with ECH; encrypted inner SNI is unavailable. SNI is routing metadata, not authentication.

`SniffRouter` remains an alternative for multiple domain routes or mixed-protocol routing:

```text
TcpListener :443 -> SniffRouter
                      |-- route (expected SNI) -> TlsServer -> protected backend
                      `-- default (unmatched)  -> TcpConnector -> real nginx HTTPS listener
```

Minimal configuration pattern:

```json
{
  "name": "sniff-router",
  "type": "SniffRouter",
  "settings": {
    "routes": [
      {
        "domain": "vpn.example.com",
        "detection": "tls",
        "next": "protected-tls-server"
      }
    ]
  },
  "next": "nginx-fallback-connector"
}
```

In this architecture:
- `SniffRouter` classifies the visible ClientHello SNI before TLS termination.
- Matching ClientHellos proceed to `TlsServer` (which does not configure `fallback-node-name`). An exact `sni` gate on `TlsServer` is optional as a redundant fail-closed check, but is not the routing mechanism.
- Mismatched visible SNIs, ClientHellos without visible SNI, and plaintext HTTP follow `SniffRouter`'s default `next` branch to the real nginx HTTPS listener without TLS decryption by WaterWall.
- ECH hides the inner SNI, but its outer ClientHello may still contain a visible server name. `SniffRouter` routes on that visible outer value: a matching outer name reaches the protected branch, while an absent or nonmatching outer name follows the default branch. It cannot route on the encrypted inner name.
- Complete ClientHellos are classified before threshold evaluation. An incomplete ClientHello below the 8192-byte `NeedMore` buffer threshold remains unassigned; `SniffRouter` has no classification timer, so listener idle timeouts (e.g. in `TcpListener`) govern unassigned timeouts.
- See `tests/examples/vless_tls_sni_camouflage_server.json` for a complete end-to-end configuration example.

**Residual Detection Boundaries**:
- **SNI is routing metadata, not authentication**: Any probe that presents the expected SNI will reach the protected `TlsServer`. Authentication must be enforced by inner protocols (such as VLESS or Trojan).
- **Inner-protocol behavior remains observable**: Rejection or fallback response bytes, connection-close behavior, and timing after a probe reaches the protected SNI can still identify the inner protocol or deployment.
- **Fallback health and observability**: If the real nginx fallback service is unreachable, returns unexpected error pages, or exhibits distinct certificate/ALPN/cipher/session properties, the deployment can be identified.
- **Timing and timeouts**: `SniffRouter` buffering and connector relay introduce small timing characteristics. Align `TcpListener` idle timeouts with the cover nginx server. WaterWall does not claim complete timing indistinguishability or byte-level TLS fingerprint equivalence.

## Implementation details

### Detailed Behavior

#### Handshake and data flow

`TlsServer` accepts line initialization only through upstream `Init`. Downstream
`Init` is a fatal callback misuse in every state, including fallback close drain;
it logs the violation and terminates the process. Downstream response payloads
remain supported on lines initialized upstream.

On upstream `Init`, `TlsServer` creates per-line OpenSSL state. Without fallback it forwards upstream `Init` to the next
node immediately. With fallback configured, it waits until the first bytes show whether the line belongs to the protected
TLS branch or the fallback branch.

After that:

- encrypted bytes coming from the previous node are fed into the TLS server handshake and record layer
- decrypted application bytes are forwarded upstream to the next node
- cleartext payload coming back from the next node is encrypted and sent downstream to the previous node

This means the next node always sees plain application data, not TLS records.

#### `Est` behavior

In Waterwall terms, downstream `Est` still represents the underlying transport becoming established.
`TlsServer` forwards that `Est` immediately; it does not wait for the TLS handshake.

TLS readiness happens later, when the handshake completes.

If the next node sends payload before the handshake is finished, `TlsServer` queues that cleartext and flushes it only after the TLS session is ready.

#### Finish behavior

`TlsServer` borrows the same normal line throughout protected TLS and raw fallback operation. A clean downstream
`Finish` synchronously hands already accepted ciphertext to the wire side, followed by a TLS `close_notify` alert when
the handshake completed. It cancels the shaping timer and bypasses any remaining record delay during this final handoff,
including during advisory Pause. Normal traffic still uses the configured record delays. The node then destroys local
TLS state and propagates WaterWall `Finish` downstream before its handler returns. This handoff does not wait for peer
acknowledgement or TCP delivery.

Peer `close_notify` starts the same synchronous local graceful termination: `TlsServer` first sends upstream `Finish`
once to the initialized cleartext branch, then sends its own `close_notify` after accepted ciphertext and completes
downstream `Finish`. It does not wait for the client to close TCP or for an idle timeout after retiring the cleartext
branch. No further callbacks go toward that branch, and reentrant application bytes are discarded during closure.

Raw upstream `Finish` instead cancels pending output and destroys TLS state without sending an alert or reflecting
callbacks toward the finished wire side. Raw fallback continues to relay the selected service's bytes and closure.

Fatal TLS failures still close the line in both directions.

### Node Metadata

Source-backed metadata:

This node explicitly disables splice for the entire chain through
`kNodeFlagBlocksSplice`, even if `kNodeFlagSupportsSplice` is also set.

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagBlocksSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `0` bytes |
