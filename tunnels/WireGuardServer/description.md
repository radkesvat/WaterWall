# WireGuardServer

`WireGuardServer` authenticates encrypted WireGuard datagrams and returns
encrypted replies through the live ingress line. Its required `mode` selects
what it delivers to the next node.

## Choose a mode

| | `packet` | `connection` |
| --- | --- | --- |
| Use case | Deliver inner IP packets to a TUN interface or another L3 node. | Open outbound TCP connections and UDP associations for authenticated accounts. |
| Peer configuration | One or more static peers with non-overlapping allowed ranges. A preshared key is optional. | A named `AuthenticationClient` supplies accounts. Static peers and preshared keys are rejected. |
| Inner traffic | Raw IP packets. The example uses IPv4 with `TunDevice`. | Unfragmented IPv4 TCP and UDP. IPv6, ICMP and fragment reassembly are unsupported. |
| Host networking | The OS handles routes, forwarding and any required NAT when a TUN interface is used. | An outbound adapter opens sockets for each flow. The server needs no TUN interface or NAT for this path. |

## Typical placement

```text
Packet mode     UdpListener -> WireGuardServer(mode=packet) -> TunDevice
Connection mode UdpListener -> WireGuardServer(mode=connection) -> TcpUdpConnector
```

Both paths carry replies in the opposite direction. The server selects UDP from
the incoming destination offer at initialization and learns the outer peer
endpoint from authenticated WireGuard traffic. In packet mode, any compatible
L3 node can consume the packets. In connection mode, you can put a compatible
router or transform before the outbound adapter. To dial the requested
destination, set the connector's address and port to
`dest_context->address` and `dest_context->port`.

## Minimal practical example

### Packet mode

Place this node after a `UdpListener` whose `next` is `vpn`. Define `tun` as
a [TunDevice](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/TunDevice) with an inner IP address. Replace the example
keys in deployments and configure each peer's allowed range.

```json
{
  "name": "vpn",
  "type": "WireGuardServer",
  "settings": {
    "mode": "packet",
    "privatekey": "EBJOHctLU2w8uteyTE+WU0hruB09Ub0vwVS+Gt9wAls=",
    "peers": [
      {
        "publickey": "dDUfRvZSDy8jZBsB4kQflTO+iwlLbR+jgb840fumqUM=",
        "allowedips": "10.50.0.4/30"
      }
    ]
  },
  "next": "tun"
}
```

See the [paired WireGuard packet tunnel](https://radkesvat.github.io/WaterWall-Docs/docs/examples/tunnels/wireguard)
for complete files, host routing and a connectivity test.

### Connection mode

Place this node after a `UdpListener` whose `next` is `vpn`. Define
`outbound` as a `TcpUdpConnector` and `accounts` as an
[AuthenticationClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/AuthenticationClient) in the same configuration.
The client uses its own service name and secret to connect to
[AuthenticationServer](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/AuthenticationServer). The account lookup is a
separate service from the traffic path.

```json
{
  "name": "vpn",
  "type": "WireGuardServer",
  "settings": {
    "mode": "connection",
    "privatekey": "EBJOHctLU2w8uteyTE+WU0hruB09Ub0vwVS+Gt9wAls=",
    "auth-client-node-name": "accounts"
  },
  "next": "outbound"
}
```

Give each account a durable, nonzero ID and a unique IPv4 CIDR in
`wireguard-allowed-ips`. The client uses the Base64 encoding of the raw
32-byte SHA-256 digest of the account password as its WireGuard private key.
The authentication service derives the matching X25519 public key. The account
collection rejects overlapping ranges. See the
[authenticated WireGuard walkthrough](https://radkesvat.github.io/WaterWall-Docs/docs/examples/tunnels/wireguard-connection)
for both endpoints and the account file.

## Settings

The node requires a named `next` in both modes. Private keys, public keys and
preshared keys use canonical Base64 encoding of 32 bytes, with 44 characters
including one trailing `=`.

| Setting | Applies to | Contract |
| --- | --- | --- |
| `mode` | Both | Required. Use `"packet"` or `"connection"`. |
| `privatekey` | Both | Required local WireGuard private key. |
| `peers` | Packet | Required nonempty array of static peers. Omit in connection mode. |
| `auth-client-node-name` | Connection | Required name of the `AuthenticationClient` node. Omit in packet mode. |
| `max-unauthenticated-ingress` | Both | Maximum live UDP endpoints awaiting peer authentication. Range 1–2147483647, default 1024. |
| `max-pending-rekey-bytes` | Both | Total allocated bytes the server can retain for packets awaiting new keys. Range 0–4294967295, default 4194304 (4 MiB). Set to 0 to disable retention. |
| `tcp-congestion-control` | Connection | Selects congestion control for inner TCP replies from the embedded `PacketsToConnection` to the client. Specify at most once as `"classic"`, `"bbr"` (BBRv1) or `"bbr3"` (BBRv3, default). The outer UDP carrier is unaffected. Packet mode rejects this setting. |
| `udp-idle-timeout-ms` | Connection | Idle timeout for an inner UDP association. Range 1–4294967295 ms, default 300000 ms. |
| `mtu` | Both | Inner IP size in bytes up to which WireGuard may add padding. Integer from 68 to 65535. Defaults to the smaller of core `misc.mtu` and 1420. |
| `max-pending-bytes` | Connection | See the [PacketsToConnection settings](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/PacketsToConnection). |

Before encryption, WireGuard rounds the inner IP packet length up to a multiple
of 16 bytes, capping the padding at `mtu` bytes of total plaintext. At or above
that size it encrypts the whole packet with zero added padding. Set the MTU of
the inner packet source and the WireGuard padding ceiling to leave room for
the carrier and WireGuard headers.
For example, on a 1500-byte path, direct UDP over IPv6 with a 40-byte IP
header leaves 1420 bytes for the inner packet. WireGuard uses the configured
ceiling without probing the path.

In connection mode, the embedded `PacketsToConnection` IPv4 interface uses
the server's resolved `mtu`. For example, with `misc.mtu` set to 1500 and
no node override, both the interface MTU and the padding ceiling are 1420.
In packet mode, set the inner packet source's MTU separately.

Each static peer requires `publickey` and `allowedips`. The latter is a
comma-separated string of 1–16 CIDRs. Whitespace is allowed only around each
CIDR. The list authorizes source addresses on decrypted incoming packets
and selects the peer for reply destinations. Keep
ranges for different peers disjoint. A peer can set `presharedkey` and
`persistentkeepalive` as described for [WireGuardClient](https://radkesvat.github.io/WaterWall-Docs/docs/noderefs/WireGuardClient).
Omit `endpoint` from server peers because authenticated incoming traffic
supplies the return endpoint.

Custom builds with `INCLUDE_WIREGUARD_SERVER` need `AuthenticationClient`,
`UserController` and `PacketsToConnection` enabled.

## Usage and troubleshooting

- **No handshake.** Check that the client can reach the outer `UdpListener`
  and that each side has the other side's matching public key. In packet mode,
  any configured preshared key must match on both sides. In connection mode,
  check the named authentication service, account status and key derivation.
- **Packet mode handshakes but passes no traffic.** Check that the client's
  inner source is in its server-side `allowedips`, the client allows the
  server's inner source, and host routes send inner traffic through the TUN.
  Check host forwarding, return routes and NAT if reaching other networks.
- **Connection mode handshakes but a flow fails.** Test an IPv4 TCP or UDP
  service that the server can reach. Verify the account's `wireguard-allowed-ips`,
  limits and expiry, and check that the outbound connector uses the requested
  destination.
- **The connection-mode IP limit is reached.** An account's distinct inner
  client source IPs with active admitted flows count across all workers.
  Multiple flows from one source share a slot. With an IP limit of one, the
  next source has to wait for the first source's last connection or association
  to close or expire. Allowed addresses with no active flows consume no slots.
  Outer endpoint changes preserve the existing inner IP reservations.

## Advanced behavior

In connection mode the server inserts
`PacketsToConnection -> account binding -> UserController` before the
configured next node. Each inner flow receives its account before outbound
initialization. Unknown, stale, disabled or expired accounts cannot gain
anonymous access. Limits apply to inner TCP connections, UDP associations and
payload, including account bandwidth, traffic quotas, expiry and first-use
accounting. Handshakes, keepalives and encrypted overhead do not consume those
quotas. Packet mode uses static peer authorization without account limits.

Connection-mode peer admission requires a valid handshake against an eligible
account. The server allocates peer state on demand as clients authenticate.
Both server modes support a dynamically sized peer table. Available memory
and processing capacity determine how many peers a node can serve.
Every 400 ms, subject to owner-loop scheduling, the server rechecks each active
peer's account, including quiet peers. Account expiry or a locally exhausted
traffic quota starts retirement even when the account table has the same version.
New handshakes and flows also check eligibility. An unchanged, eligible account
keeps its binding across a refresh. A change of key, range or account owner
starts retirement. The server releases the binding and its address range after
all workers finish cleanup successfully. Reuse requires a fresh authenticated handshake.
A failed retirement keeps the range reserved until node shutdown.

Existing authenticated peers can continue under cached account enforcement and
rekey during explicit control authentication rejection. New peers and new flows,
including delayed flow initialization, need fresh admission. Denying a new flow
preserves older eligible flows. Disablement, expiry, quota and key or range
revocation still apply.

In both modes, outbound traffic can restart an expired session while the
authenticated peer's ingress line is live. The server can retain the first inner
packet for up to 90 seconds with a 128 KiB allocation limit per peer. While
that packet is pending, the server drops newer packets for the same peer.
If the session key becomes ready while the transport is paused or the server's
dispatch queue lacks room for the held packet, the server keeps that packet in
its slot until it can start delivery on the same live, writable ingress line or
its original 90-second deadline expires. Once the held packet leaves its slot for
encryption and cross-worker output, concurrent traffic or buffer growth can
still cause final dispatch admission to drop the reply under persistent
overload. The server also discards any still-held packet if the line closes or
the binding retires.

Each ingress worker shares its line's current availability with the worker
that handles outgoing packets. A later hold can stop new admissions.
A datagram already accepted for output may still reach the same live peer.

A new UDP endpoint uses one unauthenticated ingress slot until it proves a peer.
Several peers can share an authenticated endpoint. After its last peer retires
or moves, that endpoint may wait for a new proof. When slots run out, the
server can close one of these unused endpoints to admit a new arrival.
Endpoints still serving a peer keep their association. Worker handoffs and output
waiting for earlier events share a limit of 512 messages and 8 MiB of retained
allocation per node. The server drops excess input or output and discards a
queued peer reply if the peer has moved to another ingress. See
[packet ownership](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/packets/wireguard#server-ingress)
and [worker ownership and retirement](https://radkesvat.github.io/WaterWall-Docs/docs/devguides/packets/wireguard#wireguard-worker-ownership-and-retirement)
for implementation details.
