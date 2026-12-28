<!--
Documentation version: 7
Sync note: Keep this file, WaterWall-Docs/docs/02-noderefs/VmessClient.mdx and WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/VmessClient.mdx synchronized.
-->

# VmessClient Node

## Overview

`VmessClient` sends modern VMess AEAD requests using one configured UUID or short string ID. It carries
TCP streams or fixed-destination UDP datagrams over a byte-stream transport. The
default body security is `aes-128-gcm`. IPv4, IPv6 and domain destinations are supported.

The node's address and port select the **final proxied target**. The following
`TcpConnector` selects the **VMess server endpoint**. TLS and WebSocket belong to
their existing transport nodes; VmessClient does not discover or configure them.

## Typical placement

### Placement and examples

**TCP and UDP to a fixed target**

```text
TcpUdpListener -> VmessClient -> TlsClient -> TcpConnector
```

Set `address` and `port` on `VmessClient` to a service that accepts both TCP
and UDP on the same endpoint. Set `"protocol": "dest_context->protocol"` to
follow each incoming flow.
`TcpConnector` dials the VMess server for both protocols. VMess frames the
UDP datagrams inside the TCP/TLS stream.

For applications that choose their own destinations, see the
[complete VMess over TLS example](https://radkesvat.github.io/WaterWall-Docs/docs/examples/proxies/protocol-proxies).

**Single-protocol and WebSocket variants**

```text
TcpListener    -> VmessClient -> TcpConnector
UdpListener    -> VmessClient -> TcpConnector
TcpListener    -> VmessClient -> HttpClient (WebSocket) -> TcpConnector
TcpListener    -> VmessClient -> HttpClient (WebSocket) -> TlsClient -> TcpConnector
```

For HTTP/1.1 WebSocket over TLS, configure matching HTTP/1.1 ALPN in TlsClient.
Certificate validation and SNI remain TlsClient settings.


VMess body protection is a separate choice from TLS. `none` and `zero` leave
application bodies unencrypted and unauthenticated. The default
`encrypted-counter-policy: "wrap"` eventually repeats AEAD nonces under the same
session key; it is not rekeying. `strict` closes before nonce reuse. Read the
security and counter settings before choosing a policy.

## Minimal practical example

This **node fragment** forwards TCP to `example.com:443`. Use it with
`TcpListener` and replace the sample UUID with the matching peer credential.

```json
{
  "name": "vmess-client",
  "type": "VmessClient",
  "next": "tls-client",
  "settings": {
    "uuid": "5783a3e7-e373-51cd-8642-c83782b807c5",
    "address": "example.com",
    "port": 443,
    "protocol": "tcp",
    "security": "aes-128-gcm",
    "dns-behaviour": {"resolve": false},
    "first-payload-timeout-ms": 400,
    "verbose": false
  }
}
```

`tls-client` names your configured TLS transport. Its next connector dials the
VMess server, which opens the connection to `example.com:443`.

## Configuration

### Settings

| Setting | Default | Accepted values |
| --- | --- | --- |
| `uuid` / `id` / `user-id` | Required | Dashed/compact hexadecimal UUID, or an exact UTF-8 string of 1..30 bytes mapped to UUIDv5 with the nil namespace. |
| `target-address` / `address` / `target` | Required | Literal host/IP, `dest_context->address`, or `line->dest_ctx->address`. Domains contain 1..255 non-NUL bytes. |
| `port` | Required | Integer 1..65535, `dest_context->port`, or `line->dest_ctx->port`. |
| `protocol` / `proto` | `tcp` | `tcp`/`connect`, `udp`/`udp-associate`, `dest_context->protocol`, or `line->dest_ctx->protocol`. |
| `dns-behaviour` | Local resolution disabled | Local lookup, address selection and DNS transport; see DNS behaviour below. |
| `first-payload-timeout-ms` | `400` | Integer 0..4294967295. With zero, the client submits an idle request immediately after submitting `Init` to the next node. |
| `security` | `aes-128-gcm` | `aes-128-gcm`, `chacha20-poly1305`, `auto`, `none`, or `zero`. |
| `chunk-masking` | Mode-dependent | Boolean; true except for `zero`. |
| `global-padding` | Mode-dependent | Boolean; true for encrypted modes, false for `none` and `zero`. |
| `authenticated-length` | `false` | Boolean; encrypted modes only. |
| `encrypted-counter-policy` | `wrap` | `wrap` or `strict`; local policy for each encrypted direction. |
| `send-termination` | `true` | Boolean; send the optional final empty framed record on local close. |
| `packet-encoding` | `none` | `none` or `packetaddr`; packetaddr applies only to UDP. |
| `verbose` | `false` | Reason-coded diagnostics, sampled at most once per second per node, without credentials, keys or plaintext. |

Use exactly one name from each credential/address alias group and at most one
protocol selector. Duplicate JSON keys, conflicting aliases, unsupported settings,
incorrect JSON types and invalid framing combinations fail construction. Setting names
and string values must be valid UTF-8 without embedded NULs. Server-only
user lists, fallback settings, AlterID and legacy authentication settings are not accepted.

A fixed protocol must be in the unpinned destination offer.
With `dest_context->protocol`, the client chooses an offered transport that its
configured framing supports. TCP wins when both are usable. For example,
`security: "none"` with chunk masking and global padding selects UDP on a
flexible line. A line with no usable offer closes. A pinned
DNS or SOCKS relay endpoint supplies its own exact address, port and protocol
even when the client is configured for a different protocol.
A missing dynamic address, invalid or zero port, or a dynamically selected
UDP/`zero` combination closes the association before transport Init. A fixed
UDP/`zero` configuration fails construction.

Short IDs use exact UTF-8 bytes, without trimming, case folding or Unicode normalization.
For example, `waterwall` maps to `106b9dde-356b-5769-b2f6-7ea4193ec5f7`.
Malformed UUID-sized strings and non-UUID IDs longer than 30 bytes are rejected.
A managed VmessServer requires the canonical mapped UUID in AuthenticationClient's
password database; short-name normalization applies to this client and local server
credentials only.

The UUID can be issued by the same management system used by a managed VmessServer.
VmessClient does not depend on AuthenticationClient or UserController, publish that
outbound credential as an authenticated local-peer identity, or duplicate accounting
on its UDP carrier. Admission, quotas, account rotation and user shaping remain on
the server/application side.

### DNS behaviour

Resolving a hostname means looking up its IP address. `VmessClient` can send
the final target's hostname in the VMess request, or resolve it locally and
send the selected IP instead. Local resolution runs only for an unresolved
hostname when enabled. Literal IPs and already-resolved targets need no lookup.

This setting concerns the final target reached through the proxy. The following
connector selects the proxy server's address and has its own DNS settings.
Without `dns-behaviour`, local resolution is disabled.

Packetaddr requires an IP target. An unresolved hostname must be resolved locally
first; disabling lookup does not make packetaddr accept hostnames.

Configure this lookup with `settings.dns-behaviour`:

```json
{
  "dns-behaviour": {
    "resolve": true,
    "mode": "direct",
    "strategy": "prefer-ipv4",
    "servers": ["203.0.113.53:53"]
  }
}
```

The address is a documentation placeholder; replace it with your resolver.

| Field | Meaning |
| --- | --- |
| `resolve` | Required boolean: `true` allows lookup of unresolved hostnames; `false` disables local lookup. |
| `mode` | `native` (default when enabled), `direct`, or `chain`. |
| `strategy` | `core-settings`, `accept-dns-returned-order`, `prefer-ipv4`, `prefer-ipv6`, `only-ipv4`, or `only-ipv6`; omission uses this consumer's default address preference. |
| `servers` | 1–32 numeric IP, IP:port or [IPv6]:port endpoints; required for direct/chain and rejected for native. |
| `dns-next` | Nonempty DNS-entry name for chain only. |

`native` uses core DNS settings and the worker's shared resolver. It is the default
DNS transport when local resolution is enabled.

`direct` sends DNS queries through a private WaterWall TCP/UDP connector to the
servers you specify.

`chain` sends DNS queries through a selected chain. Use a path with encryption,
such as your VPN, to protect those queries; the mode alone does not encrypt them.
The DNS path must carry both UDP queries and TCP fallback. A route or lookup
failure does not switch to native DNS or another mode.

In `chain` mode, omitting `dns-next` sends DNS requests through this proxy client
and its following transport. To use another path, set `dns-next` to a separate
DNS branch that does not already belong to another node. Leave the field omitted
to use this node; do not set it to this node's own name.

The disabled form is exactly `"dns-behaviour": {"resolve": false}`. It rejects `mode`, `strategy`, `servers` and `dns-next`. Empty/null/non-object policies, unknown fields and numeric strategies are rejected. Strategy names use the canonical lowercase strings above. `core-settings` chooses address preference only and never changes DNS transport.

`resolve: false` keeps the hostname in requests that support it. The following connector still selects the independent proxy/VPN endpoint and has its own DNS policy. Use a numeric outer endpoint or an independent bootstrap path.

Packetaddr still requires an IP target after preparation/resolution. A shared DNS entry must support both TCP and UDP with the configured VMess framing.

See [DomainResolver](../../WaterWall-Docs/docs/02-noderefs/DomainResolver.mdx) for native, direct and protected-chain configuration examples and core option limits. This policy controls lookups owned by this node; it does not configure PTC fake DNS, TunDevice system DNS or every DNS source in the program.

## Usage and troubleshooting

### Destination-context example

To preserve an incoming proxy/router destination:

```json
{
  "name": "vmess-client",
  "type": "VmessClient",
  "next": "tcp-to-vmess-server",
  "settings": {
    "id": "5783a3e7-e373-51cd-8642-c83782b807c5",
    "address": "dest_context->address",
    "port": "dest_context->port",
    "protocol": "dest_context->protocol",
    "security": "chacha20-poly1305"
  }
}
```

### Read-only stats

The registered node API operation `stats` accepts an empty JSON object `{}` of at
most 64 bytes including whitespace. It has no reset or mutation operation. Access
requires the ordinary APIServer node/operation permission; see the shared
[node-operation contracts](../../WaterWall-Docs/docs/05-devguides/api/node-operations.mdx) in the node reference.

The fixed JSON response includes effective security/options/protocol, counter,
termination and packet encoding settings, approximate active application/carrier
counts, successful TX/RX body records, application bytes, wire bytes, wrap counts,
fixed close/drop reasons and suppressed verbose messages. Every uint64 counter is
a decimal JSON string, preserving full precision. Application bytes exclude
packetaddr envelopes and count successfully encoded TX data and delivered RX data;
wire bytes count submitted TX/received RX bytes including handshake and framing.
Framed EOF contributes a record but no application bytes. Snapshots load atomic
counters independently and are approximate while traffic continues; they never
traverse live lines. The client owns no destination backend, auth cache or replay
table. Invalid/nonempty bodies, expired deadlines and insufficient result/working
budgets return an API error. Working memory includes 4,608 bytes of fixed render/
metadata scratch plus the actual result-pool allocation charge.

In `reasons`, `admission_refused` counts failures to start or rearm the
first-payload timer. Wire data arriving before the request counts as
`malformed_header`. The client reports a queue or record storage refusal as
`retained_input`. On framed TCP, a transport close partway through a record
aborts the stream and counts as `length_failure` for a partial length or
`body_failure` once the length is complete. Each connection records its
close reason once.

### Build and limitations

`INCLUDE_VMESS_CLIENT` enables the node in standard builds. VmessClient and VmessServer
share the internal VmessCommon codec and its direct OpenSSL provider requirement
(3.3 or newer for streaming SHAKE), independently of the generic crypto backend.
Client-only builds need neither VmessServer nor AuthenticationClient/UserController.

The complete expanded chain uses ordinary buffers; new output retains full onward
pool padding.

Unsupported features include legacy headers, AlterID, AES-CFB, AES-CTR, Mux.Cool, XUDP,
reverse commands, automatic account/security switching, reconnect/replay and new
transport implementations.

WaterWall Mux framing is custom and does not provide external VMess Mux.Cool interoperability.

## Advanced behavior

### Security and framing

All modes use authenticated AEAD request and response headers. `none` and `zero`
leave application bodies unencrypted and unauthenticated. TLS remains separately
configured. Select `zero` manually for TCP over TLS, or framed `none` for UDP,
when TLS should provide body protection. The client never infers TLS or downgrades
body security from its neighbors.

`auto` resolves once during node construction. It selects AES-GCM when runtime
CPU/OS capabilities prove AES and carryless multiplication acceleration and the
VMess OpenSSL provider supports AES; otherwise it prefers available ChaCha20-Poly1305.
An unavailable explicit cipher fails construction. Auto never selects `none`/`zero`.

| Security and command | Masking | Global padding | Authenticated lengths |
| --- | --- | --- | --- |
| AES-GCM or ChaCha, TCP/UDP | Optional | Optional; requires masking | Optional |
| `none`, TCP | Optional | Disabled | Disabled |
| `none`, UDP | Optional | Optional; requires masking | Disabled |
| `zero`, TCP | Disabled | Disabled | Disabled |

`none` uses chunk framing; `zero` represents unframed NONE and supports TCP only.
Authenticated lengths replace ordinary/masked lengths and do not require masking.
With authenticated lengths and global padding, SHAKE advances for padding rather
than a length mask. Request-header padding is an independent random 0..15 bytes.

For the internal bits CHUNK=1, MASK=4, PADDING=8 and AUTH_LENGTH=16, the supported
combinations are `1,5,13,17,21,29` for encrypted modes, `1,5` for TCP NONE,
`1,5,13` for UDP NONE, and `0` for zero. These are not a JSON bitmask setting.

## Implementation details

### Request timing and response handling

`Init` prepares the destination and submits the next `Init`. The first
eligible payload sends immediately, even before Est or during an advisory hold.
The client generates the timestamp, request key/IV, response marker, AuthID
randomness, nonce and padding when it commits the request. If application
data starts the request, the header and first encoded body record share one
ordinary buffer. Larger TCP input is split into ordered records of at most
16 KiB.

Every direct TCP Est is forwarded, including repeats. UDP carrier Est maps
to the application once. The idle deadline starts as soon as the client
submits `Init` to the next node.
In UDP mode the TCP carrier's `Init` may still be queued. With a zero timeout
the header can precede data generated by Est. TCP sends an idle header even
during an advisory hold. A UDP carrier checks current pressure when its
idle header becomes due. If paused, it waits until the hold clears.
An eligible payload still sends immediately.
Empty TCP input does not start a request. One output can span multiple system
calls, TCP packets or TLS records.

For a service that sends a greeting first, set `first-payload-timeout-ms` to
`0` to avoid waiting 400 ms for application data. With the default, data that
arrives during that window still goes out immediately with the request.

Outbound input never waits for a VMess response. There is no separate response-wait
deadline: VmessServer can legitimately wait for backend response data before sending
its response header. Existing transport lifecycle and timeouts remain applicable.
The client authenticates a bounded variable response, checks its expected marker
and exact outer command length, and consumes optional options/commands without
applying SwitchAccount, endpoint or credential changes. Coalesced body bytes remain
in order. Bad tags, malformed lengths and incorrect authenticated markers close
the affected connection.

### UDP, bounds and lifecycle

The application UDP line is borrowed. VmessClient creates and owns one same-worker
TCP carrier per association and preserves one fixed final target. Each accepted
datagram becomes one record; every complete nonempty received record becomes one
datagram. Native UDP drops empty local datagrams; every mode drops datagrams above
its maximum without splitting or starting a request. The idle timer can still emit
a header. An empty framed record means termination, after tag verification where
applicable.

| Body profile | Maximum local UDP payload |
| --- | --- |
| AES/ChaCha, ordinary/masked length | 65,519 bytes |
| AES/ChaCha, ordinary/masked length and padding | 65,456 bytes |
| AES/ChaCha, authenticated length | 65,535 bytes |
| AES/ChaCha, authenticated length and padding | 65,472 bytes |
| NONE, ordinary/masked length | 65,535 bytes |
| NONE, masked length and padding | 65,472 bytes |

With `packet-encoding=packetaddr`, command 2 targets the exact magic destination
`sp.packet-addr.v2fly.arpa:0`; that marker is never passed to DNS or a connector.
Each record contains a family/IP/port envelope followed by one application datagram.
The client retains one fixed target and carrier. Reply source IP/port must match
that target; unexpected sources are dropped and counted. Malformed envelopes close
the association. Header-only envelopes preserve empty application datagrams, while
an empty outer VMess record remains EOF. Subtract 7 bytes for IPv4 or 19 for IPv6
from the table above for the maximum packetaddr application payload.

Packetaddr requires an IP target. Explicit local DNS can resolve a domain first;
if the target remains a hostname with local resolution disabled, the association is refused before transport Init.
Fixed TCP with packetaddr fails construction; dynamic TCP keeps ordinary encoding.
This envelope is independent of Mux.Cool and XUDP and adds no carrier pooling.

Each direction has inclusive retained-input bounds of 2 MiB logical bytes
and 8 MiB charged allocation, including active popped buffers and
incomplete fragments. These protect admission/storage; they are not a rate limiter
or a total-process RSS limit. On delivery, the client compacts short
fragments when useful before counting them against the local limit. Complete
admitted records drain incrementally and in FIFO order even if delivery causes
an advisory hold. A large UDP response can span several worker turns. The
unread wire bytes stay within the same input budget and later reads follow
them in order.

VmessServer retains its 64 KiB unauthenticated-input limit. A sufficiently large
early plaintext burst can exceed that wire limit after framing while identification
is pending. The client does not treat the response as an authentication acknowledgement,
pace implicitly, enlarge the server allowance or reconnect/replay a refused burst.

The default `encrypted-counter-policy=wrap` uses every data ordinal 0..65,535
and continues from 65,535 to 0 under the same session keys. This intentionally
repeats the 16-bit AEAD nonce sequence for mainstream interoperability: it is not
rekeying and does not preserve AEAD nonce uniqueness. Authenticated lengths use the
same ordinal; SHAKE masking/padding continues without reset.

`strict` keeps outgoing data at 0..65,534 and reserves 65,535 for EOF. Valid incoming
data at 65,535 is delivered, then the association closes before nonce reuse.
NONE/zero accept this setting without an encrypted-counter effect. Counter policy
is local and adds no negotiation; a strict endpoint can close a wrap peer at its limit.

Orderly Finish closes the entire association and never starts a request.
Abort cancels pending output without emitting a terminal record. With
`send-termination=true` the client can send one bounded final record toward
an open wire side after request submission. False omits the record and keeps
the same full-close behavior, including on strict counter exhaustion. Both
settings accept valid incoming EOF. Raw zero has no explicit framed EOF.
These choices are local and require no handshake negotiation.

The client stops accepting new work before its last write. It never sends
Finish back to the closing side. Earlier writes can delay notification of
the opposite side and cleanup of a dependent carrier. Each line's cleanup
cancels its timer and pending work, releases retained buffers and wipes
session keys. During shutdown the source owner drains the borrowed line
and its dependent carrier before chain and pool teardown. The client stays
active for the whole connection, including `none` and `zero`.

### Node Metadata

Source-backed metadata from `instance/node.c`:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagBlocksSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `0` bytes |
