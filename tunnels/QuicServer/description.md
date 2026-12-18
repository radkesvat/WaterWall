# QuicServer

## Overview

`QuicServer` decrypts upstream carrier datagrams into a raw application byte
stream and encrypts downstream application bytes into QUIC datagrams. Google
QUICHE performs QUIC v1/TLS 1.3. Existing adapters accept peers and own their
normal WaterWall lines; this node creates no listener or socket.

The server selects UDP from the incoming carrier offer before initializing
the association. Its separate application line offers TCP.

## Typical placement

```text
UdpListener -> QuicServer -> TcpConnector
UdpListener -> QuicServer -> VlessServer -> SpeedTestServer
```

## Minimal practical example

Node fragment; define the referenced neighbors and peers in the same deployment.

Feed this node from a datagram carrier, replace the certificate/key paths, and define `application-out` for the decoded application stream. The client must trust this certificate and use its name. Both peers must agree on ALPN; `h3` does not make this an HTTP/3 server.

```json
{
  "name": "quic-server",
  "type": "QuicServer",
  "next": "application-out",
  "settings": {
    "cert-file": "server.crt",
    "key-file": "server.key",
    "protocol": "h3"
  }
}
```

See [Configuration](#configuration) for defaults and conditional requirements and [Usage and troubleshooting](#usage-and-troubleshooting) for complete examples and operational limits.

## Configuration

### Server settings

| Setting | Default | Behavior |
| --- | --- | --- |
| `cert-file` | Required | Readable PEM certificate chain, leaf first. |
| `key-file` | Required | Readable matching PEM private key. |

Unreadable or malformed credentials and mismatched certificate/private-key pairs
fail startup. The server retains its signing configuration until every session
has retired. Certificate hot reload and client-certificate authentication are
outside this node's interface. QUICHE parses the first valid Initial and
preserves QUIC anti-amplification before peer address validation; an existing
WaterWall line does not by itself validate that address.

### Shared settings

Both nodes use BBRv2 for outgoing QUIC traffic. Each peer selects its
congestion controller locally.

| Setting | Default | Accepted values and behavior |
| --- | --- | --- |
| `protocol` | `"h3"` | One exact, printable ASCII ALPN identifier, 1–255 bytes. Both peers must agree. |
| `handshake-timeout-ms` | `10000` | Integer 1–86,400,000. The handshake and stream opening must both complete within this fixed interval. |
| `idle-timeout-ms` | `60000` | Integer 1–86,400,000. Both peers advertise a network idle limit. The server adds three seconds of grace to the smaller value. Keepalive traffic can keep an idle application connected, and the carrier can close sooner. |
| `close-drain-timeout-ms` | `30000` | Integer 1–86,400,000. Local delivery deadline from the first local application Finish or peer FIN, including before handshake readiness; it is not extended by progress or retries. |
| `max-packet-size` | `1350` | Integer 1200–1452. Maximum emitted QUIC datagram. Input independently accepts up to 1,472 bytes. |
| `max-buffered-bytes` | `8388608` | Integer 65,536–67,108,864. Per-line bound for each independent retained application/output backlog, including accepted unacknowledged plaintext. |
| `max-buffered-buffers` | `1024` | Integer 1–65,536. Per-backlog entry bound. Very small limits can close the connection during a handshake or a burst of packets. |
| `receive-window-bytes` | `4194304` | Integer 16,384–16,777,216 up to `max-buffered-bytes`. Fixed receive window for both stream and connection. |
| `verbose` | `false` | Boolean extra diagnostics; does not log plaintext, private keys or session secrets. |

Integers must be JSON integer tokens. Strings, booleans and fractional numbers do
not satisfy integer fields. Invalid values fail startup with a setting-specific
diagnostic. If you set `max-buffered-bytes` below 4 MiB, also set
`receive-window-bytes` to a value that fits within that budget. For example,
a 2 MiB budget (`2097152`) can use a 1 MiB window (`1048576`).

Each configured entry reserves descriptor storage: require
`(max-buffered-buffers + 1) * 24 <= max-buffered-bytes`. A send ledger reserves
16 bytes per configured entry. Wire events reserve
`(max-buffered-buffers + 1) * 24` bytes and plaintext/control events reserve
`(max-buffered-buffers + 2) * 24` bytes for payload descriptors and the
READY/PEER_FIN/CLOSED controls. These backing charges count toward allocation
budgets even while the rings are empty; closing releases them.

## Usage and troubleshooting

### Example

```json
{
  "name": "quic-server",
  "type": "QuicServer",
  "next": "application-out",
  "settings": {
    "cert-file": "server.crt",
    "key-file": "server.key",
    "protocol": "h3"
  }
}
```

`name`, `type`, `next` and an object `settings` are required. `type` must be
exactly `QuicServer`. Full UDP and TCP client/server configurations and
local certificate instructions are in
[`tunnels/QuicClient/examples`](https://github.com/radkesvat/WaterWall/tree/main/tunnels/QuicClient/examples).

For a TCP carrier, use `TcpListener -> UdpOverTcpServer -> QuicServer` and
place `UdpOverTcpClient` between the peer's `QuicClient` and `TcpConnector`.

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
`QuicServer.prev` and `QuicClient.next`. The QUIC nodes drop empty carrier
datagrams and those larger than 1,472 bytes.

The client sends one encrypted opening byte `0x00` before application data. The
server consumes it internally, allowing a server-first application to send even
when the client has no application bytes. A real leading NUL in application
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
Before readiness, admitted application data waits in FIFO order under hard
budgets. Carrier Pause and Resume propagate to the application, including
repeats, while the local send hold is clear. A carrier Resume cannot
clear that local hold. QUIC loss alarms, ACK processing and ordered ready
output continue through advisory Pause.
Local send pressure asks only the application producer to pause when any
retained byte count, entry count or allocation charge exceeds three quarters
of its limit. It resumes only when all three fall below one half; equality
preserves the hold. The allocation limit is twice the byte budget. ACK-only
input can release accepted send storage and clear this pressure.

Configured byte and entry limits apply independently to the documented
backlogs. WaterWall-owned retained allocation charge is also bounded to twice
the associated byte budget. Accepted send chunks remain charged while
unacknowledged; a later ACK cannot bypass an earlier outstanding ledger entry.
These limits do not claim a hard cap on every QUICHE heap allocation.

An adjacent UDP adapter may stop reads during an external Pause, including
ACK ingress. A finite pause can recover; a sufficiently long pause may expire
QUIC deadlines. Both nodes block splice and do not implement connection pooling,
migration across carrier lines, NAT-rebinding reassociation, resumption or 0-RTT.

Application-side `Finish` immediately detaches the application and stops all
callbacks toward it. Both nodes retain the carrier and QUIC engine to deliver
already accepted bytes, then a stream FIN, under congestion control and loss
recovery. This also applies to application Finish before handshake readiness.
The first local application Finish or peer FIN starts the fixed local
`close-drain-timeout-ms` deadline. Handshake, idle, transport failure and process
shutdown can end the association sooner; retries and ACKs never restart it.

Receiving peer FIN delivers preceding decoded bytes, then finishes and detaches
the application. If the application had paused carrier reads, local Finish or
peer FIN releases that hold after detachment so the live carrier can receive
ACKs and FIN. Already accepted output still drains before CONNECTION_CLOSE.
After the local FIN is acknowledged and peer FIN is received, the engine enters
QUIC closing/draining. Its separate fixed retention interval is at most three
probe timeouts (PTO), capped by `close-drain-timeout-ms`; it handles late close
traffic without reopening the application. Acknowledged payload bytes alone do not complete this phase;
FIN acknowledgement remains required. Expiry before confirmation
is logged as unconfirmed delivery. No finite timeout guarantees delivery through
an indefinitely unavailable network.

Carrier-side Finish and shutdown abort outstanding delivery and retire
remaining line participants. FIN closes the entire application association.
A reset or other protocol failure also closes it.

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
| `layer_group_prev_node` | `kNodeLayer4Datagram` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `0` bytes |
