<!--
Documentation version: 157
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/TcpUdpListener.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/TcpUdpListener.mdx, and all files must keep the same documentation version.
-->

# TcpUdpListener Node

## Overview

`TcpUdpListener` is a chain-head wrapper around `TcpListener` and `UdpListener`. It registers both child listeners with
the same listener settings so TCP and UDP traffic can be accepted on the same address and port set, then forwards both
transports into one shared next node.

Each accepted line offers its own exact destination transport before `Init`. A
TCP client creates a TCP line and a UDP peer creates a UDP line.

It does not create connection lines itself. The internal `TcpListener` owns TCP line creation and destruction, and the
internal `UdpListener` owns UDP peer-line creation and destruction.

## Typical placement

`TcpUdpListener` is used at the beginning of a chain when one service should receive both TCP and UDP on the same port or
port set:

```text
TcpUdpListener -> SpeedTestServer
TcpUdpListener -> SniffRouter -> ...
TcpUdpListener -> SomeProtocolServer -> ...
TcpUdpListener -> [optional middle tunnels] -> Socks5Server -> TcpUdpConnector
```

To carry both services, configure a path that accepts TCP byte streams and
complete UDP datagrams or routes each to a compatible branch.

`TcpUdpListener` is the standard built-in entry node for `Socks5Server` with `udp: true`: its TCP child accepts the
SOCKS5 control connection, while its UDP child supplies the dynamic endpoint provider. A plain `TcpListener` supports
only SOCKS5 TCP/`CONNECT` and cannot satisfy `UDP ASSOCIATE`.


## Minimal practical example

### TCP and UDP DNS relay

#### One local DNS entry for TCP and UDP

```json
{
  "name": "local-dns-relay",
  "nodes": [
    {
      "name": "dns-in",
      "type": "TcpUdpListener",
      "settings": {
        "address": "127.0.0.1",
        "port": 1053
      },
      "next": "dns-out"
    },
    {
      "name": "dns-out",
      "type": "TcpUdpConnector",
      "settings": {
        "address": "192.0.2.53",
        "port": 53
      }
    }
  ]
}
```
Save this complete node config in a file listed by `core.json.configs`.
Configure the DNS client to query `127.0.0.1:1053`, and replace `192.0.2.53` with
a resolver that accepts both TCP and UDP on port 53. TCP queries stay TCP; UDP
queries stay UDP. WaterWall does not implement a DNS cache or convert between
the protocols. Both use the same selected backend address and port.


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this wrapper node.

- `type` `(string)`
  Must be exactly `"TcpUdpListener"`.

- `next` `(string)`
  The next node that should receive both accepted TCP lines and UDP peer lines.

#### `settings`

The `settings` object is passed to both internal child listeners.

- `address` `(string)`
  Bind address for both TCP and UDP listeners.

One of `port` or `port-range` is required.

- `port` `(number or array of numbers)`
  One explicit port or a list of explicit ports used by both TCP and UDP.

- `port-range` `(array[2])`
  A contiguous port range used by both TCP and UDP.

### Optional `settings` Fields

Most options are inherited directly from `TcpListener` and `UdpListener`:

- `nodelay` applies to the internal TCP listener and defaults to `true`.
- `linger-on-normal-close` applies only to the internal `TcpListener` and defaults to `true`.
- `large-send-buffer` and `large-recv-buffer` are parsed by both child listeners; an explicit `false` also leaves kernel defaults unchanged for dynamic UDP child sockets.
- `interface`, `fwmark`, `balance-group`, `balance-interval`, `multiport-backend`, `whitelist`, and `blacklist` are passed to both child listeners.

See `TcpListener` and `UdpListener` documentation for the exact behavior of each setting.

## Usage and troubleshooting

### Configuration Example

```json
{
  "name": "mixed-listener",
  "type": "TcpUdpListener",
  "settings": {
    "address": "0.0.0.0",
    "port": [443, 8443],
    "nodelay": true,
    "large-send-buffer": true,
    "large-recv-buffer": true,
    "interface": "eth0",
    "fwmark": 10,
    "balance-group": "public-mixed",
    "balance-interval": 30000,
    "multiport-backend": "socket",
    "whitelist": [
      "192.168.1.0/24",
      "2001:db8::/64"
    ],
    "blacklist": [
      "192.168.1.50/32"
    ]
  },
  "next": "next-node-name"
}
```

### Notes And Caveats

- Both child listeners use the same port configuration. This node is not for different TCP and UDP port sets.
- The next node must tolerate both transports, or the config should route by protocol after this wrapper.
- Do not replace this node with `TcpListener` in a `Socks5Server` topology that enables UDP; `TcpListener` has no dynamic
  UDP provider.
- UDP pause semantics remain `UdpListener` semantics: paused UDP peer lines drop inbound datagrams instead of buffering them.
- Dynamic endpoint allocation uses an ephemeral UDP port from the internal child, not this wrapper's configured static
  TCP/UDP port.
- No payload bytes are added or removed, so the node requires no left padding.

## Advanced behavior

### Dynamic UDP Endpoint Delegation

For a compatible protocol tunnel later in the same chain, including `Socks5Server`, `TcpUdpListener` delegates the typed
dynamic UDP endpoint provider capability to its internal `UdpListener`. `Socks5Server` discovers this provider
automatically from its finalized preceding path; no provider node name or JSON API setting is required. The internal
child still owns the dynamic socket, its worker-local endpoint registry, and every provider-created normal line; the
wrapper only preserves the normal chain path.

Ingress therefore remains:

```text
dynamic UDP child endpoint -> UdpListener child -> TcpUdpListener -> normal next chain
```

The wrapper uses the line source protocol on the downstream return path, so a dynamic UDP response is routed back to the
UDP child. The wrapper must not close, drain, or drive its child's endpoint lifecycle a second time.

The child enforces the endpoint's normalized expected peer IP before line
creation, a configured nonzero source port exactly, and a first-valid-packet pin
when the configured source port is zero. Mismatches are silent drops and do not
close or message the associated TCP control line.

## Implementation details

### What It Does

- creates one internal `TcpListener`
- creates one internal `UdpListener`
- passes the same `settings` object to both child listeners
- forwards upstream `Init`, `Payload`, `Pause`, `Resume`, `Est`, and `Finish` from either child listener to the next node
- routes downstream callbacks back to the correct child listener using the exact line source protocol
- includes both child listeners in the chain so their line states are allocated normally

### Lifecycle And Direction Rules

The internal child listeners are the real socket adapters:

- TCP accept or UDP first packet creates the line in the child listener.
- Child upstream callbacks enter `TcpUdpListener`.
- `TcpUdpListener` forwards those callbacks with `tunnelNextUpStream*`.
- Downstream callbacks from the next node enter `TcpUdpListener`.
- `TcpUdpListener` selects the internal TCP or UDP listener from `lineGetSourceAddressContext(line)`.
- The selected child listener handles downstream writes, pauses, resumes, establishment, and finish.

`TcpUdpListener` has no per-line state and never calls `lineDestroy()`.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainHead` &#124; `kNodeFlagSupportsSplice` |
| `can_have_prev` | `false` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayerNone` |
| `layer_group_next_node` | `kNodeLayer4` |
| `required_padding_left` | `0` bytes |

### UDP splice sending

UDP receives remain ordinary buffers. On an eligible Linux chain, UDP sends accept ordinary data or a real prefix plus a private-pipe body as one datagram to its explicit destination, including empty datagrams. Supported layouts use pipe-to-socket splice. Highly fragmented pipes, or failure to establish a safe fragment bound before sending, use a complete ordinary fallback before socket assembly. Oversized datagrams are rejected without splitting.

Pressure before assembly retains the existing drop policy, without a UDP retry queue. An incomplete splice or failed commit after priming retires only the affected socket; its associated normal lines close through their owners. Shared-socket peers can therefore close together. No truncated remainder is retried, and unrelated sockets remain active. Ordinary sends retain their existing error policy.

The flag does not bypass platform support, `misc.splice`, packet exclusion, or support from every node in the final expanded/merged chain. No end-to-end zero-copy or measured performance gain is promised.

Both internal listener nodes retain their capability flags. The TCP branch can use its existing splice receive/send path only when the entire expanded chain is eligible; UDP receives stay ordinary. Protocol selection is unchanged.
