<!--
Documentation version: 155
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/SniffRouter.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/SniffRouter.mdx, and all files must keep the same documentation version.
-->

# SniffRouter

## Overview

`SniffRouter` is primarily a simple, convenient layer-4 routing node for common
domain-sniffing setups. It can be placed **right after a `TlsServer`**
(TLS termination) to route by the first decrypted HTTP/1 request, or before TLS
termination to route by the TLS ClientHello SNI.

The first matching route selects its `next` node for the entire connection.
If no route matches, the connection uses the top-level `next`. Omit `routes`
to initialize that destination immediately, even for server-first protocols.

This makes it possible to share one TLS port between multiple HTTP backends and
a default tunnel/fail path.

Most HTTP Host and TLS SNI configurations can also be expressed with the more
flexible [`Router`](../Router/description.md) node. Start with `SniffRouter` when
you want the shorter domain-to-destination configuration shown here. Use
`Router` when you need HTTP/2 or HTTP/3 sniffing, richer matching, combined rule
conditions, or more flexible routing behavior.

## Typical placement

Place this after TLS termination to inspect HTTP/1 Host, or before TLS termination to inspect ClientHello SNI.

```text
TcpListener -> TlsServer -> SniffRouter -> default destination
                               -> matching route destination
```

## Minimal practical example

Node fragment; define the referenced neighbors and peers in the same deployment.

Replace the example domains and define each named destination, including `default_destination`. Feed clear HTTP Host or the supported TLS ClientHello bytes at the placement described above. Route order and detection limits are specified below.

```json
{
  "name": "sniff-router",
  "type": "SniffRouter",
  "settings": {
    "routes": [
      {
        "domain": "one.example.com",
        "next": "destination_one"
      },
      {
        "domain": "two.example.com",
        "next": "destination_two"
      },
      {
        "domain": "three.example.com",
        "next": "destination_three"
      }
    ]
  },
  "next": "default_destination"
}
```

See [Configuration](#configuration) for defaults and conditional requirements and [Usage and troubleshooting](#usage-and-troubleshooting) for complete examples and operational limits.

## Configuration

### Domain Matching

Domain matching is case-insensitive.

- `example.com` matches exactly `example.com`.
- `*.example.com` matches subdomains such as `www.example.com` and
  `api.edge.example.com`, but not `example.com` itself.
- Only the literal `*` matches every non-empty Host or SNI. Trailing dots
  are removed from domain names. A wildcard still needs a suffix, so
  `*.example.com.` is valid and `*.` and `*..` fail at startup.

Host header ports are ignored for matching, so `example.com:443` matches
`example.com`.

HTTP/1 detection recognizes the case-sensitive methods supported by HttpClient
and HttpServer, including `PROPFIND` and `M-SEARCH`. It waits for the entire
header block before reading `Host`.
HTTP/2 cleartext prefaces do not carry an HTTP/1 `Host` header, so they fall
back to top-level `next` unless routed by some earlier tunnel.

TLS SNI matching uses the same domain patterns as HTTP Host matching. The TLS
sniffer accepts a ClientHello split across TLS records, including splits inside
the handshake header or SNI. Fragmented handshakes use at most 8192 bytes of
reassembly storage. Incomplete input retains the bounded sniff window; complete
single-record ClientHellos use direct parsing.

### Settings

| key | type | required | description |
|-----|------|----------|-------------|
| `routes` | array | no | Ordered list of routes. If present, the array must be nonempty. |
| `sniff-timeout-ms` | integer | no | Fixed classification deadline in milliseconds, `1..2147483647`. Omit to disable. |

Each route object:

| key | type | required | description |
|-----|------|----------|-------------|
| `domains` | string or array of strings | yes | domain patterns for HTTP/1 Host and TLS SNI matching |
| `detection` | string or array of strings | no | omitted means both `["http1", "tls"]`; set one value explicitly to restrict the route to one method |
| `next` | string | yes | target node name for matching connections |

`domain` may be used instead of `domains` for a single domain. `target` is
accepted as an alias for route `next`.

The old `http` detection value has been removed and migrated to `http1`.
Former TLS aliases such as `client-hello` and `tls-client-hello` have also been
removed; use `tls`.

The node itself must define top-level `next`, which is the default fallback.
Routes are checked in order; the first matching domain wins.

## Usage and troubleshooting

### Basic domain routing: SniffRouter and Router

For example, on a listener path where no earlier node supplied a destination
domain, this `SniffRouter` sends three HTTP/1 Host names to three separate
destinations:

```json
{
  "name": "sniff-router",
  "type": "SniffRouter",
  "settings": {
    "routes": [
      { "domain": "one.example.com", "next": "destination_one" },
      { "domain": "two.example.com", "next": "destination_two" },
      { "domain": "three.example.com", "next": "destination_three" }
    ]
  },
  "next": "default_destination"
}
```

The equivalent `Router` configuration uses root-level sniffing and domain rule
conditions:

```json
{
  "name": "router",
  "type": "Router",
  "settings": {
    "sniffing": ["http1"],
    "rules": [
      { "destination-domain": "one.example.com", "target": "destination_one" },
      { "destination-domain": "two.example.com", "target": "destination_two" },
      { "destination-domain": "three.example.com", "target": "destination_three" }
    ]
  },
  "next": "default_destination"
}
```

In both forms, entries are checked in order and top-level `next` is the
fallback. The main difference for this basic case is vocabulary: a
`SniffRouter` route uses `domain`/`domains` and `next`, while a `Router` rule
uses `destination-domain` and `target`.

## Advanced behavior

### How it works

- The top-level `next` is the fallback upstream continuation.
- Each route target is folded into the **same chain** during `onChain`, so it
  gets a per-line state slot and its downstream traffic returns through the
  router to the previous node. Sharing a chain does not make a node inside
  another configured branch a valid target. The default branch and repeated
  explicit targets remain valid, including their private inserted helpers.
- With routes configured, SniffRouter waits for client bytes, initializes the
  selected branch and replays the buffered bytes in order.
- SniffRouter checks for complete HTTP headers or a complete single-record
  ClientHello before applying the 8,192-byte cutoff. If the input still needs
  more bytes at that point, the connection uses `next`. A partial HTTP header
  block can therefore fall back even when the `Host` line is already visible.
- With `"sniff-timeout-ms": 10000`, a ten-second timer starts the first time
  classification needs more input. Further fragments do not extend the deadline.
  Selection cancels the timer. Expiry or failure to start the timer closes the
  connection without starting either branch. Listener idle limits still apply.
  Even a partial read refreshes the active idle timeout on TcpListener
  (default 600 seconds). The initial timeout (default 60 seconds) covers the
  wait for the first bytes.
- Input submitted during branch `Init` or replay waits in this line's queue
  until SniffRouter finishes submitting the initial batch.

- SniffRouter selects a transport during `Init`, preferring TCP when the line
  offers both. The selected branch sees the exact protocol in `Init`. For UDP,
  a FIFO keeps each delivery, including empty datagrams. SniffRouter inspects
  the first datagram directly and combines bytes only if it needs more input.
  Each queued datagram retains its own source, destination, peer port and
  listener port. The FIFO admits at most 2 MiB of payload, 4 MiB of retained
  charge including route snapshots, and 1,024 deliveries during
  classification. Overflow
  closes only initialized sides. Replay preserves UDP contents, boundaries and
  order even if the branch changes the destination.
- Before selection, an upstream `Pause` stays pending until `Resume` clears it.
  SniffRouter delivers any outstanding `Pause` after branch `Init`, before
  replay. Signals submitted during `Init` follow the original payloads,
  including repeated notifications. Replay proceeds without waiting for `Resume`.
- When no route matches, SniffRouter submits Init and the initial replay,
  then clears its protocol state and forwards transparently at the same
  position. An explicitly matched route remains active, including one that
  names top-level `next`. Transport establishment travels downstream in both
  cases. Only the selected branch participates in closure.

### TLS SNI routing and Nginx Camouflage

`SniffRouter` can be placed **before** `TlsServer` to inspect the TLS ClientHello SNI and route matching domains to a protected TLS termination pipeline, while falling back all other connections to a real cover service (such as an nginx HTTPS server).

```text
TcpListener :443 -> SniffRouter
                      |-- route (expected SNI) -> TlsServer -> VlessServer -> ...
                      `-- default (unmatched)  -> TcpConnector -> real nginx :443
```

Configuration example:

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

#### Routing and Buffering Behavior

- **Matching SNI**: Connections presenting a valid TLS ClientHello with an SNI matching the configured domain route to `protected-tls-server`.
- **Default Fallback**: Connections with mismatched SNI, absent SNI, unparseable input, or plaintext HTTP on the TLS port route to top-level `next` (`nginx-fallback-connector`).
- **Initial Replay**: Initial stream bytes buffered during sniffing are replayed intact in FIFO order; callback and TCP packet segmentation are not preserved. UDP replay preserves each datagram, including empty datagrams.
- The [sniff window and classification deadline](#how-it-works) also apply to this TLS-only route.
- **Why a Real Nginx TLS Fallback**: Routing default traffic to a real nginx HTTPS listener ensures unknown SNI handshakes, no-SNI handshakes, and plaintext HTTP receive authentic nginx responses and error pages (such as HTTP 400 "The plain HTTP request was sent to HTTPS port"), avoiding synthetic handshake rejection fingerprints.
- See `tests/examples/vless_tls_sni_camouflage_server.json` for a complete server example.

### Advanced: Reverse-Tunnel Handshake Routing

This feature is only for a reverse-tunneling topology that contains
`ReverseClient` and `ReverseServer`. It is not a general traffic-direction
setting. `ReverseClient` creates spare outbound links and supplies a private
handshake at the start of each link; ordinary chains without these nodes do not
supply that handshake and should not configure this detector.

It is useful when one decrypted TLS entry point carries both those spare links
and a camouflage website with the same SNI:

```text
TcpListener -> TlsServer -> SniffRouter
                              |-- private link handshake -> ReverseServer
                              `-- default next           -> TcpConnector nginx
```

Advanced settings:

| key | type | required | description |
|-----|------|----------|-------------|
| `reverse-secret-length` | integer | no | private handshake length; default `640`, valid range `1` to `1024` |
| `reverse-secret` | ASCII string | no | XOR secret used to derive the private handshake; must match both peer nodes |

Use `"detection": "reverse"` on the route. `"reverse-tls"` and
`"reverse-handshake"` are aliases. A route using only this detector may omit
`domain`/`domains`, and supplied domain patterns are ignored. If it is combined
with `http1` or `tls`, domains remain required for those matching methods.

```json
{
  "name": "sniff-router",
  "type": "SniffRouter",
  "settings": {
    "reverse-secret-length": 640,
    "reverse-secret": "shared-secret",
    "routes": [
      {
        "detection": "reverse",
        "next": "reverse_server"
      }
    ]
  },
  "next": "camouflage_site"
}
```

The default signature is 640 bytes of `0xFF`. SniffRouter derives customized
bytes exactly as `ReverseClient` and `ReverseServer` do, so all three nodes must
use identical settings. Put SniffRouter after TLS termination: the handshake
must start at byte zero of the decrypted stream. SniffRouter replays it intact,
and `ReverseServer` re-validates and strips it. A partial first-payload prefix
logs a warning and immediately uses top-level `next`; a fronting proxy's
PROXY-protocol header must be stripped before SniffRouter. `Router` does not
currently provide this detector.

## Implementation details

### Splice Support

While the route is undecided, SniffRouter materializes each complete splice payload
into ordinary memory before buffering and classification. Buffered bytes are
replayed intact to the selected branch. During selected-branch `Init` and
initial replay, the worker accepts additional upstream input as ordinary
buffers and delivers each one separately in submission order. After startup,
payloads pass through unchanged in both directions. Complete headers are
classified before the incomplete-input cutoff.

Splice activation still requires an eligible finalized chain and `misc.splice`.
Every configured route and internal helper participates in that check. A route
containing TlsServer therefore disables splice for the entire merged chain,
including lines taking another route.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4` |
| `layer_group_next_node` | `kNodeLayer4` |
| `required_padding_left` | `0` bytes |
