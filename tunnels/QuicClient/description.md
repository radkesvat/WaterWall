# QuicClient

## Overview

`QuicClient` encrypts upstream application bytes into a raw QUIC stream and
decrypts downstream carrier datagrams back into application bytes. Google
QUICHE performs the real QUIC v1/TLS 1.3 handshake, packet cryptography, loss
recovery and congestion control. The node opens no socket and resolves no
transport destination. Configure the following carrier separately. The new
carrier keeps the copied destination address and port for dynamic routing.
`QuicClient` clears the destination pin and resolver DNS marker on the
carrier before Init so the outbound adapter can select its configured peer.

The client selects TCP from the incoming application offer before opening
its independent UDP carrier. An incompatible application line closes before
carrier creation.

## Typical placement

```text
TcpListener -> QuicClient -> UdpConnector
SpeedTestClient -> VlessClient -> QuicClient -> UdpConnector
```

## Minimal practical example

Node fragment; define the referenced neighbors and peers in the same deployment.

Define `carrier-out` as a datagram carrier to the QuicServer peer. Replace the SNI and CA path with the peer identity and trust bundle. Both peers must agree on ALPN. The value `h3` is only an ALPN label here: this is raw QUIC, not HTTP/3.

```json
{
  "name": "quic-client",
  "type": "QuicClient",
  "next": "carrier-out",
  "settings": {
    "sni": "quic.example.test",
    "verify": true,
    "ca-file": "server.crt",
    "protocol": "h3"
  }
}
```

See [Configuration](#configuration) for defaults and conditional requirements and [Usage and troubleshooting](#usage-and-troubleshooting) for complete examples and operational limits.

## Configuration

### Client settings

| Setting | Default | Behavior |
| --- | --- | --- |
| `sni` | Required | ASCII DNS/A-label server name, 1–253 bytes; used for TLS SNI and hostname verification. It does not resolve or replace the carrier destination. |
| `verify` | `true` | Boolean; verifies certificate chain, trust, validity period and hostname. Explicit `false` disables trust/name checks while retaining the encrypted handshake. |
| `ca-file` | Bundled trust roots | Optional PEM trust bundle. When supplied it replaces the bundled trust source. No network certificate fetch occurs. |

DNS names outside ASCII must be supplied as A-label/punycode. Unreadable or
malformed trust bundles fail startup. Certificate, hostname, ALPN and QUIC
version mismatch fail the connection without fallback.

### Shared settings

Both nodes use BBRv2 for outgoing QUIC traffic. Each peer selects its
congestion controller locally.

| Setting | Default | Accepted values and behavior |
| --- | --- | --- |
| `protocol` | `"h3"` | One exact, printable ASCII ALPN identifier, 1–255 bytes. Both peers must agree. |
| `handshake-timeout-ms` | `10000` | Integer 1–86,400,000. The handshake and stream opening must both complete within this fixed interval. |
| `idle-timeout-ms` | `60000` | Integer 1–86,400,000. Both peers advertise a network idle limit. The smaller value applies. Keepalive traffic can keep an idle application connected, and the carrier can close sooner. |
| `close-drain-timeout-ms` | `30000` | Integer 1–86,400,000. Local delivery timeout from application `Finish` submission or receipt of the peer's FIN and all preceding bytes, whichever comes first. A receive-only drain also counts from carrier `Finish` submission. The earliest deadline applies. |
| `max-packet-size` | `1350` | Integer 1200–1452. Maximum emitted QUIC datagram. Input independently accepts up to 1,472 bytes. |
| `max-buffered-bytes` | `8388608` | Integer 65,536–67,108,864. Per-connection bound for each independent retained application/output backlog, including accepted unacknowledged plaintext. |
| `max-buffered-buffers` | `1024` | Integer 1–65,536. Per-backlog entry bound. Very small limits can close the connection during a handshake or a burst of packets. |
| `receive-window-bytes` | `4194304` | Integer 16,384–16,777,216 up to `max-buffered-bytes`. Fixed receive window for both stream and connection. |
| `verbose` | `false` | Boolean extra diagnostics; does not log plaintext, private keys or session secrets. |

Integers must be JSON integer tokens. Strings, booleans and fractional numbers do
not satisfy integer fields. Invalid values fail startup with a setting-specific
diagnostic. If you set `max-buffered-bytes` below 4 MiB, also set
`receive-window-bytes` to a value that fits within that budget. For example,
a 2 MiB budget (`2097152`) can use a 1 MiB window (`1048576`).

Choose limits that satisfy
`(max-buffered-buffers + 1) * 24 <= max-buffered-bytes`. The send ledger
reserves 16 bytes per configured entry. Datagrams and the CLOSED event
reserve `(max-buffered-buffers + 1) * 24` bytes in the wire budget. The
READY event reserves another 24 bytes in the application output budget.
These reservations count even while the queues are empty. QUICHE holds
unread stream bytes and FIN in its receive window.

## Usage and troubleshooting

### Example

```json
{
  "name": "quic-client",
  "type": "QuicClient",
  "next": "carrier-out",
  "settings": {
    "sni": "quic.example.test",
    "verify": true,
    "ca-file": "server.crt",
    "protocol": "h3"
  }
}
```

`name`, `type`, `next` and an object `settings` are required. `type` must be
exactly `QuicClient`. Full UDP and TCP client/server configurations and
local certificate instructions are in
[`tunnels/QuicClient/examples`](https://github.com/radkesvat/WaterWall/tree/main/tunnels/QuicClient/examples).

For a TCP carrier, use `UdpOverTcpClient` and `UdpOverTcpServer` as a pair.

```text
Client: TcpListener -> QuicClient -> UdpOverTcpClient -> TcpConnector
Server: TcpListener -> UdpOverTcpServer -> QuicServer -> TcpConnector
```

## Advanced behavior

### Carrier and application semantics

The application interface is a reliable byte stream. Application Payload buffer
boundaries are not preserved. Each association has one QUIC connection and one
client-initiated bidirectional stream. `QuicClient` borrows the application's
normal line and owns a separate carrier line. `QuicServer` borrows the carrier's
normal line and owns a separate service line. This separates application closure
from the lifetime needed for delivery and acknowledgements. Adapters own their
sockets. The runtime releases each normal line once its participants
and pending lifetime holds have retired.

Each carrier Payload is exactly one complete QUIC datagram. The carrier is on
`QuicClient.next` and `QuicServer.prev`. The QUIC nodes drop empty carrier
datagrams and those larger than 1,472 bytes.

The client sends one encrypted opening byte `0x00` before application data. The
server consumes it internally. Only a valid opening after the handshake
starts the service connection. The service can send its greeting immediately,
even when the client has no application bytes. A real leading NUL in application
data remains intact. Extra application streams and the QUIC DATAGRAM application
extension are not exposed.

`protocol="h3"` announces ALPN only. The stream mapping is private raw QUIC,
with no HTTP/3 requests, responses, QPACK or HTTP control streams. Ordinary
HTTP/3 peers cannot use it. This setting makes no Chrome/Cloudflare
impersonation or classifier claim and does not change `HttpClient`/`HttpServer`.

## Implementation details

### Flow, storage and close

The client relays each carrier `Est` downstream to its application. The
server relays each service `Est` downstream to its carrier. The handshake
and stream opening proceed independently of these notifications.
Before readiness, QUIC retains accepted writes in its connection budget.
They can outlive the application line. Later writes waiting at the
WaterWall input gate use the line's own budget. Carrier pressure and the local send queue can each pause the
application producer. It can resume once both conditions clear. QUIC
loss alarms, ACK processing and ordered output already ready to send
continue while the producer is paused.
QUIC blocks application input and pauses the producer when any
retained byte count, entry count or allocation charge exceeds three quarters
of its limit. It resumes only when all three fall below one half; equality
preserves the hold. The allocation limit is twice the byte budget. ACK-only
input can release accepted send storage and clear this pressure.
WaterWall replays queued writes when the local hold clears.

Configured byte and entry limits apply independently to the documented
backlogs. WaterWall-owned retained allocation charge is also bounded to twice
the associated byte budget. Accepted send chunks remain charged while
unacknowledged; a later ACK cannot bypass an earlier outstanding ledger entry.
These limits do not claim a hard cap on every QUICHE heap allocation.

If the application stops reading, QUIC keeps receiving carrier packets.
Unread bytes stay in QUICHE. Once the receive window fills, the peer waits
for more credit in that direction. ACKs, control packets and traffic in the
opposite direction can still pass. Reading again returns credit to the peer.
Idle and delivery deadlines still apply.

Both nodes block splice and do not implement connection pooling,
migration across carrier lines, NAT-rebinding reassociation, resumption or 0-RTT.

While the application path is open, QUIC waits for WaterWall to hand off
earlier decoded bytes before processing the peer's stream FIN. This order
also holds when the application pauses temporarily.

If the application's TCP adapter sees EOF on a read, replies that WaterWall
already queued there can still drain in order. Once the path to the
application closes permanently, QUIC discards newly decoded replies.
It can process the peer's FIN without waiting for those queued replies
to drain. Incoming ACKs can free space for
earlier application writes to enter QUIC before `Finish` detaches the application.

Both nodes retain the carrier and QUIC engine to deliver
already accepted bytes, then a stream FIN, under congestion control and loss
recovery. This includes a client application that finishes before handshake readiness.
While the carrier is active, `close-drain-timeout-ms` starts when the local
application submits `Finish` or QUIC has received the peer's FIN and
every byte before it, whichever comes first. Handshake or idle timeouts, transport failure and shutdown
can end the association sooner. Progress and retries never extend the deadline.

Accepted output drains before CONNECTION_CLOSE. If the peer ends the
connection while the application is still attached, QUIC aborts the
application because the connection close can discard unread bytes.
After the local FIN is acknowledged and peer FIN is received, the engine enters
QUIC closing/draining. Its separate fixed retention interval is at most three
probe timeouts (PTO), capped by `close-drain-timeout-ms`; it handles late close
traffic without reopening the application. Acknowledged payload bytes alone do not complete this phase;
FIN acknowledgement remains required. Expiry before confirmation
is logged as unconfirmed delivery. No finite timeout guarantees delivery through
an indefinitely unavailable network.

An ordinary carrier `Finish` arrives downstream at `QuicClient` and upstream
at `QuicServer`. If no inbound work remains, the association closes directly.
If a live application is still owed decoded bytes, QUIC processes the
remaining input, including datagrams already accepted from the carrier.
It sends and receives no new datagrams.

For this receive-only drain, `close-drain-timeout-ms` counts from carrier
`Finish` submission, including time spent in WaterWall's queue. Any earlier
QUIC delivery deadline and WaterWall line deadlines still apply, even
while the application is blocked.

This drain ends with a normal application `Finish` only if QUIC has received
the peer's stream FIN and handed off all bytes in order, without gaps or
errors. Otherwise the application line aborts. Forced Abort and shutdown
skip this final pass.

FIN closes the entire application association. A reset or other protocol
failure also closes it.

### Node Metadata

Both nodes are Layer 4 transforms with separate application and carrier lines: they allow previous and next
nodes, advertise `kNodeFlagBlocksSplice`, and require zero additional left
padding. They do not inspect or reject neighboring adapter types. Google QUICHE
and its runtime dependencies are linked statically through the shared prefixed
BoringSSL provider.

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagBlocksSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayer4Datagram` |
| `required_padding_left` | `0` bytes |
