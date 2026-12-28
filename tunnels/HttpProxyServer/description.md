# HttpProxyServer

## Overview

`HttpProxyServer` accepts HTTP/1.0 and HTTP/1.1 forward-proxy requests and CONNECT tunnels. It is a platform-independent L4 middle node.

Set the listening address and port on `TcpListener`. Each client connection
carries one proxy request.

- **Ordinary HTTP** requires an absolute `http://` URI. The proxy uses its
  authority for routing and rebuilds `Host` from it, even if the client sent
  a different valid `Host`. It forwards an origin-form HTTP/1.1 request and
  adds `Connection: close` to both that request and the final response.
  Open a new connection for another request.
- **CONNECT** requires an explicit port from 1 through 65535. After accepting
  the request, the proxy relays bytes in both directions until close. HTTPS
  clients use this mode.

`HttpClient` and `HttpServer` carry WaterWall traffic inside HTTP framing. They do not provide this forward-proxy interface. Mixed SOCKS/HTTP ports, outbound HTTP proxy negotiation, TLS interception, Upgrade/WebSocket, and HTTP/2 or HTTP/3 proxy interfaces are unsupported. Valid extension methods such as PROPFIND are forwarded; TRACE receives 405. Authenticated `OPTIONS *` and OPTIONS with Max-Forwards zero receive a local empty response and close; forwarded OPTIONS decrements Max-Forwards.

## Typical placement

```text
TcpListener -> HttpProxyServer -> configured outbound chain
```

The listener owns the incoming TCP socket and creates the normal line.
`HttpProxyServer` borrows that line and selects at most one outbound route
on it. The selected chain opens the outbound connection. The proxy creates
no separate outbound line. It stays active on the original line until
close, including during CONNECT and authentication fallback.


## Minimal practical example

Use the supplied `tunnels/HttpProxyServer/examples/local-users/` directory.
The JSON below is a **settings fragment**; that directory contains the complete
`core.json` and node config. HTTP Basic does not encrypt credentials; this
example stays on loopback.

### Standalone local-users example

> **Unlimited, untracked access:** Local `users` provide username/password access only. Their usage is not tracked by WaterWall's user-account system, and no per-user traffic quota, connection/IP limit, bandwidth limit, or account expiry is enforced for these credentials. They have unlimited per-user allowances and can abuse that access or exhaust server resources. Use `auth-client-node-name` for tracked accounts and its supported limits. Proxy buffer limits, timeouts, routing policy, and any separately configured enforcement still apply.

The supplied `local-users/config.json` uses `TcpListener -> HttpProxyServer -> TcpConnector` with these proxy settings:

```json
{
  "users": [
    { "username": "alice", "password": "replace-alice-password" },
    { "username": "bob", "password": "replace-bob-password" }
  ]
}
```

From `tunnels/HttpProxyServer/examples/local-users/`, run the built executable with `--restricted-config` (for example, `../../../../build/msvc/Release/Waterwall.exe --restricted-config` on Windows). No AuthenticationClient, AuthenticationServer, or users database is required. Replace the sample passwords before use. With an HTTP origin listening on loopback port 8000:

```sh
curl --noproxy "" --proxy http://127.0.0.1:8080 --proxy-basic --proxy-user alice:replace-alice-password http://127.0.0.1:8000/
```


## Configuration

### Settings

| Setting | Default / accepted values |
| --- | --- |
| `no-auth` | false; set true for unauthenticated access, omitting both other selectors |
| `users` | Nonempty array of `{ "username": "...", "password": "..." }`; unlimited, untracked access (warning below) |
| `auth-client-node-name` | Existing AuthenticationClient for tracked accounts; exclusive with users and no-auth true |
| `fallback-node-name` | Optional name of a distinct stream service that receives the original bytes, including credentials, on authentication failure |
| `sweep-interval-ms` | 1000; tracked-mode UserController enforcement interval |
| `max-header-bytes` | 32768; 1024–65536, per request/response header block |
| `max-pending-bytes` | 262144; 65536–1048576, at least the header limit |
| `header-timeout-ms` | 15000; deadline from the first byte of an active incomplete header |
| `connect-timeout-ms` | 30000 ms from the selected branch's `Init` to its first genuine `Est`, including routing and name resolution |
| `idle-timeout-ms` | 300000; no-progress deadline for idle clients, responses, bodies, and relay |
| `verbose` | false; credentials and complete untrusted headers are never logged |

> **Local users warning:** Local `users` provide username/password access only. Their usage is not tracked by WaterWall's user-account system, and no per-user traffic quota, connection/IP limit, bandwidth limit, or account expiry is enforced for these credentials. They have unlimited per-user allowances and can abuse that access or exhaust server resources. Use `auth-client-node-name` for tracked accounts and its supported limits. Proxy buffer limits, timeouts, routing policy, and any separately configured enforcement still apply.

Timeouts and the sweep interval are integers from 1 through 2147483647 milliseconds. Unknown, duplicate, conflicting, missing, and incorrectly typed settings fail startup. Both a previous and next L4 node are required by topology validation.

Fixed limits are an 8192-byte start line, 128 header fields, a 1024-byte chunk-size/extension line, a 16384-byte/64-field trailer section, and 32 informational responses per exchange. Pending content is counted across both directions, including queued rewritten headers. The working budget `P = max-pending-bytes` covers four coalesced stream/output buffers with allocation charge at most `4 * P`. Each direction also permits one already-delivered remainder of at most `D = 2 MiB` bytes. This fixed per-direction headroom is independent of pool sizes, RAM profile and splice settings. Total retained logical bytes are at most `P + 2 * D`. A single delivery is limited to `P + D`. The proxy can store the first part in available working space even if the selected backend is paused. The remainder still has to fit in `D`. Each remainder uses ordinary best-fit storage with payload capacity at most `max(small capacity, 2 * D)` plus cache-line rounding, full pool padding, the sbuf header, and aligned-allocation overhead. Deferred input participates in pressure and drains FIFO before newer bytes; header parsing/rewrite scratch and credentials have separate bounded storage. Input is processed in streaming slices, so the pending limit is not a body-size limit. Pressure pauses production and resumes below the low watermark; overflow closes the exchange.

While a direction holds a deferred remainder, WaterWall queues further
input in that direction. The proxy can still process a response when
an upload stalls.

### Authentication and accounting

Up to two separately bounded header blocks remain available during chunked bodies so trailer validation also honors Connection-nominated hop-by-hop fields. Each is limited by max-header-bytes and is released when framing completes or the session closes.

Choose exactly one mode: `no-auth: true`, local `users`, or `auth-client-node-name`. For either authenticated mode, `no-auth` may be absent or false. Conflicting selectors, even null or invalid selectors, fail startup; an empty local array never enables unauthenticated access.

Local entries have exactly two required string fields, `username` and `password`. Each contains 1-255 bytes in the parsed string representation, with no control bytes or DEL. Usernames cannot contain a colon; passwords can. Matching is exact and case-sensitive, without trimming or Unicode normalization. Configured and supplied bytes must match, including UTF-8 bytes. Embedded NUL is unsupported; the wire decoder rejects it. The existing cJSON string representation is used. Duplicate exact pairs, duplicate or unknown object fields (including policy fields such as `limit`, `enabled`, or `expire-at-ms`) fail startup. The same username with different passwords, or different usernames with the same password, is allowed; both components must match one entry.

The local list is copied at startup and remains immutable until shutdown. Change it by restarting WaterWall with the new configuration. Live edits, active revocation and hot reload are not provided. Passwords are stored in configuration, and HTTP Basic itself does not encrypt credentials.

In authenticated modes the proxy checks Basic `Proxy-Authorization` once
per connection, before opening the protected route or answering local
OPTIONS. Without fallback, missing, unsupported or rejected credentials
produce `407` with `Proxy-Authenticate: Basic realm="WaterWall"`, an empty
body and `Connection: close`. An unavailable AuthenticationClient produces
`503` in tracked mode. Local mode uses the configured list. Duplicate
credential fields are malformed. The proxy strips `Proxy-Authorization`
from forwarded HTTP requests even in no-auth mode and keeps the origin's
`Authorization` field.

Base64 must be canonical and valid. Username and password must each contain 1–255 bytes, with no NUL or control bytes; the first colon separates them. Provisioned and supplied bytes must match exactly, including UTF-8 bytes when used. No Unicode normalization or charset conversion is performed. The AuthenticationServer user's `password` field stores the complete `username:password`; its `name` is account metadata.

The selected route sees the original line's routing mark, source and
listener metadata, and any identity markers set by earlier nodes. Before
starting the protected route, the proxy adds one marker for the validated
identity in either authenticated mode.

- Local `users` add credentials only. This mode creates no account handle,
  usage report, reservation or per-user enforcement timer.
- Tracked mode adds the user handle and credentials. It inserts an internal
  `UserController` for admission, accounting, limits and active revocation.
  Do not add a second controller for this authentication layer. Enforcement
  continues throughout a CONNECT tunnel.

Policies configured independently on the chain still apply.

## Usage and troubleshooting

### Complete examples

The repository supplies complete `core.json` and `config.json` inputs:

- `tunnels/HttpProxyServer/examples/noauth/`: separate loopback SOCKS port 1080 and HTTP port 8080, with independent connectors.
- `tunnels/HttpProxyServer/examples/local-users/`: standalone loopback HTTP port 8080 with two sample local pairs and no account services or users database.
- `tunnels/HttpProxyServer/examples/authenticated/`: loopback HTTP port 8080, AuthenticationClient/AuthenticationServer, and sample `users.json` with `user:pass`.

Run from the selected example directory so relative config/database paths resolve:

```text
/path/to/Waterwall --restricted-config --config:core.json
```

On Windows, use the absolute path to `Waterwall.exe` with the same arguments from that directory. The public launch identity must meet the Windows launcher's elevation requirements. Native Windows artifact, CPU/OS, IOCP, console, and recovery qualification are separate from this platform-independent node contract.

The `tests/cases/http_proxy/` fixture also demonstrates a Router-selected outbound branch that reaches a sentinel despite an unavailable requested transport endpoint. It exercises both proxy listeners and real authentication without an external node or script in the runtime chain.

## Advanced behavior

### Authentication fallback

`fallback-node-name` selects a distinct stream service when authentication
fails. This includes missing credentials, an unsupported scheme, rejected
Basic encoding, a local pair mismatch, an unavailable AuthenticationClient
or users table, and account rejection for an unknown or mismatched user,
disabled or expired account, exceeded limit or missing required account ID.
The setting has no effect in `no-auth` mode.

The named service and any private helper at its input must accept the
original byte stream. A datagram-only fallback fails startup. A converter
farther along the path can still use UDP.

Malformed HTTP, duplicate authorization fields, invalid authority or
framing, unsupported features, header limits and timeouts, internal
authentication errors and local storage failures do not select fallback.
Successful authentication rules out fallback, including for local OPTIONS
and CONNECT. A later UserController, routing, DNS or origin failure ends
the exchange.

The proxy selects the fallback route on the original line and bypasses
its private UserController. It preserves inherited identity and the routing
mark. Rejected credentials never become an identity marker. The fallback
service receives the original header, body and all following bytes exactly
as sent, including the request target, whitespace, hop-by-hop fields and
**rejected `Proxy-Authorization` credentials**. Choose a service trusted to
receive them. The proxy never logs these bytes.

The proxy then relays raw bytes in both directions until close. It sends
no local authentication error, CONNECT success, Continue or OPTIONS reply.
Even if the remaining bytes form another HTTP request, only the fallback
service interprets them and decides how to respond.

If the Linux connector confirms that the fallback service closed only its write side, the client-facing listener can send the response and FIN, then briefly discard late client writes to reduce the risk of a reset. The listener uses ordinary TCP close if the backend closes fully or the connector cannot confirm a half-close. Both outcomes apply with either value of `linger-on-normal-close`.

Before branch `Init`, the proxy marks the line for fallback and selects TCP.
The fallback service chooses its own address and port. A protected `next`
is still required. Use a separate branch with no previous owner and no path
back to the proxy or its internal controller. These nodes can follow a
`TcpListener` in the same configuration.

```json
[
  {
    "name": "proxy", "type": "HttpProxyServer", "next": "protected",
    "settings": {
      "users": [{ "username": "alice", "password": "replace-me" }],
      "fallback-node-name": "fallback-service"
    }
  },
  {
    "name": "protected", "type": "TcpConnector",
    "settings": { "address": "dest_context->address", "port": "dest_context->port" }
  },
  {
    "name": "fallback-service", "type": "TcpConnector",
    "settings": { "address": "127.0.0.1", "port": 8081 }
  }
]
```

Handoff starts immediately. The HTTP header deadline ends at selection.
The connect deadline runs until the first genuine `Est`, even if data
arrives earlier. The idle deadline applies throughout relay. A failure
closes the stream without an HTTP error or a second routing attempt.
On service EOF, accepted replies drain toward the client subject to
receiver pressure. On client Finish, the proxy releases undeliverable
replies and drains accepted uploads toward the live service.

When fallback is possible, the proxy keeps a temporary copy of the original
request header, bounded by `max-header-bytes + 1`. It wipes the copy after
deciding the route or rejecting the request. Replay counts against the working
budget before branch `Init`. The body and following bytes stay in their
existing buffers under the same `P` and `D` limits. Ready fallback relay
can preserve splice buffers under the same conditions as CONNECT.

### CONNECT stream handoff

After validation, the proxy sets the requested destination on the incoming
line and initializes the protected route. It checks the result of `Init`
before sending one `200 Connection Established`. This response precedes
tunnel bytes in both directions, including early data received during
`Init`. It can arrive before the outbound dial completes.

An immediate refusal during `Init` produces `502`, even if the route
reported `Est` first. The client receives no success or early banner.
Expiry of the connect or idle deadline before success produces `504`.
After success, a failure closes the raw stream. The proxy forwards the
first genuine `Est` toward the client and clears the connect deadline
independently of the HTTP response.

```text
TcpListener -> HttpProxyServer -> TrojanServer -> TcpConnector
```

In this chain, the client can send the Trojan protocol header through the CONNECT stream after receiving `200`. `TrojanServer` can select its outbound destination from that header.

### Streaming and routing

For ordinary HTTP/1.0 and HTTP/1.1, the proxy handles one request and one
final response, then closes the connection even if either side asks for
keep-alive. It discards pipelined requests after the first request ends,
whether they arrive in the same read or later. Even a second request to
the same host needs a new connection. The proxy never retries a request
or switches to a second route.

Fixed-length and chunked bodies stream incrementally. The proxy supports
close-delimited responses, HEAD and other bodyless responses, informational
responses, `Expect: 100-continue` and early final responses. An early final
response stops the upload. The proxy filters hop-by-hop fields and appends
`Via`. It preserves the origin's status, redirects, cookies, challenges and
content without following redirects.

The proxy validates the request headers, authority and credentials before
starting the route. It rejects duplicate or list-valued `Content-Length`,
a combination of `Content-Length` and `Transfer-Encoding`, unsupported
transfer coding stacks, folded fields, invalid authorities, malformed
chunks and prohibited trailers. A later body error ends the exchange.
Bytes already sent cannot be recalled. After committing a final response,
the proxy closes on error without appending another response.

On orderly client Finish, the proxy drains accepted uploads toward the
live destination without waiting for a new reply. This includes raw bytes
in an established CONNECT tunnel. For ordinary HTTP, a body shorter than
`Content-Length` or an incomplete chunked message aborts the exchange.

The configured outbound chain handles DNS and connections. IPv4 literals
must use strict dotted decimal, IPv6 literals require brackets, and domain
names must use ASCII or A-labels. The proxy rejects userinfo, fragments,
encoded authorities, zone identifiers, ambiguous numeric addresses and
invalid ports. Escaped path and query bytes retain their meaning.
A `Router` or remote tunnel can select a transport peer different from
the requested authority or its locally resolved address.

For HTTP/1.0 the proxy removes a single `Expect: 100-continue` and forwards
the body without waiting for Continue. It converts chunked responses to
close-delimited output and drops trailers. Both POSIX and Windows IOCP
adapters treat read EOF as full closure. Clients that need a response
should keep the connection open until they receive it.

## Implementation details

### Cached Account Admission

With AuthenticationClient, admission uses its last valid RAM table and clock basis during ordinary network outages
and re-authentication. Cached enabled status, expiry, traffic quota and local connection/IP reservations still apply.
No initial cache, stopping, terminal accounting-continuity failure or explicit client credential rejection blocks new
admission. Only validated authorization clears that rejection; existing authorized traffic keeps cached enforcement and
accounting. Offline administrative changes apply after refresh. Local allowances can overshoot aggregate limits across
multiple disconnected clients; they are not global reservations.

### Splice buffers

On eligible Linux chains, HttpProxyServer accepts splice input in both directions.
HTTP requests and responses, including bodies and trailers, are fully materialized
for parsing. CONNECT transition data, fallback replay and paused input
also become ordinary buffers before entering session storage. Once CONNECT
success has been handed off, or fallback Init and older directional replay have
completed, a complete new splice buffer can pass intact to an unpaused receiver.
Ordinary HTTP never becomes opaque merely because a destination was selected.

Before initializing the outbound route for ordinary HTTP, the proxy
requests ordinary reads in both directions on the same line. CONNECT
and fallback leave the line's read preferences unchanged. The proxy
still accepts splice input already in flight or arriving through Mux.

Conversion temporarily allocates one ordinary input of at most `P + D` logical
bytes, with the existing remainder allocation bound: `max(small capacity, 2 * D)`
plus alignment, onward padding and buffer header overhead. Existing admission
still bounds retained bytes; this is neither an RSS bound nor a promise of no
copying. All retained session buffers remain ordinary.

Core `misc.splice`, platform support and every node in the expanded chain,
including UserController, DomainResolver and fallback branches, determine
eligibility. Disabled or unsupported chains retain ordinary behavior. No new
proxy setting is required; HttpClient and HttpServer remain ordinary-only.

### Node Metadata

Source-backed metadata from `tunnels/HttpProxyServer/instance/node.c`:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `0` bytes |
