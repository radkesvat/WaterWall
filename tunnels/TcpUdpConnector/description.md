<!--
Documentation version: 157
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/TcpUdpConnector.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/TcpUdpConnector.mdx, and all files must keep the same documentation version.
-->

# TcpUdpConnector Node

## Overview

`TcpUdpConnector` is a chain-end wrapper around `TcpConnector` and `UdpConnector`. It lets one chain end connect TCP
lines through `TcpConnector` and UDP lines through `UdpConnector` while using one shared connector settings object.

It does not create or destroy connection lines itself. The previous chain head or bridge owns line creation, and the
selected internal connector owns the real outbound socket state for that line.

## Typical placement

`TcpUdpConnector` is used at the end of a chain when one outbound configuration should support both TCP and UDP:

```text
Socks5Server -> TcpUdpConnector
TcpUdpListener -> SniffRouter -> TcpUdpConnector
PacketsToConnection -> TcpUdpConnector
```

The line must offer TCP, UDP, or both in its destination context.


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
  Must be exactly `"TcpUdpConnector"`.

This node is a chain end and must not have `next`.

#### `settings`

The `settings` object is passed to both internal child connectors.

- `address` `(string)`
  Destination address rule. It can be a constant IP/domain, `"src_context->address"`, or `"dest_context->address"`.

- `port` `(number or string)`
  Destination port rule. It can be a constant port, `"src_context->port"`, or `"dest_context->port"`.

Alternatively, use the `addresses` array supported by `TcpConnector` and `UdpConnector`.

### Optional `settings` Fields

Most options are inherited directly from `TcpConnector` and `UdpConnector`:

- `dns-behaviour` sets one shared DNS policy for both child connectors.
- `large-send-buffer`, `large-recv-buffer`, `interface`, `source-ip`, and `fwmark` are parsed by both child connectors where supported.
- `nodelay` and `fastopen` apply to the internal `TcpConnector`.
- `linger-on-normal-close` applies only to the internal `TcpConnector` and defaults to `true`.
- `linger-max-discard-bytes` applies only to the internal `TcpConnector`. It defaults to `1048576` (1 MiB per ordinary socket); explicit `0` disables the byte cap. The TCP connector's fallback exemptions and flush deadlines apply.
- `balance-mode` applies to the internal `UdpConnector`.

See `TcpConnector` and `UdpConnector` documentation for detailed destination selection and socket behavior.

### DNS behaviour

Resolving a hostname means looking up its IP address before connecting or sending.
The selected TCP or UDP connector first prepares the destination from this node's
settings. It performs a lookup only when that destination is an unresolved
hostname and local resolution is enabled. Literal IPs and already-resolved
destinations need no lookup.

This is the endpoint the connector will reach: the application target in a direct
chain, or the proxy server after a proxy client. Both children use the same DNS
policy. Without `dns-behaviour`, local resolution is enabled in `native` mode,
using the core `dns.domain-strategy` preference.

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

For `chain`, set `dns-next` to the name of a separate DNS branch that supports
both UDP and TCP. The branch must not already belong to another node. This node
has no default DNS branch; naming this node itself is not allowed.

The disabled form is exactly `"dns-behaviour": {"resolve": false}`. It rejects `mode`, `strategy`, `servers` and `dns-next`. Empty/null/non-object policies, unknown fields and numeric strategies are rejected. Strategy names use the canonical lowercase strings above. `core-settings` chooses address preference only and never changes DNS transport.

For a weighted list, use only one of `addresses`, `adresses` and
`destinations`. TCP selects one target per line.

With `resolve: false`, only numeric or already-resolved targets can
succeed. There is no native DNS fallback. In UDP packet mode the child
prepares all candidates before sending the first datagram. It selects by
weight among usable targets on each send. Each UDP line owns one private
socket per usable family.

Both private TCP/UDP children use one authoritative provider, channel/cache owner and DNS-branch binding. This node has no default shared DNS entry; supply `dns-next` for chain mode.

See [DomainResolver](../../WaterWall-Docs/docs/02-noderefs/DomainResolver.mdx) for native, direct and protected-chain configuration examples and core option limits. This policy controls lookups owned by this node; it does not configure PTC fake DNS, TunDevice system DNS or every DNS source in the program.

## Usage and troubleshooting

### Configuration Example

```json
{
  "name": "mixed-out",
  "type": "TcpUdpConnector",
  "settings": {
    "address": "dest_context->address",
    "port": "dest_context->port",
    "dns-behaviour": {"resolve": true, "strategy": "prefer-ipv4"},
    "nodelay": true,
    "fastopen": false,
    "large-send-buffer": true,
    "large-recv-buffer": true,
    "interface": "eth0",
    "fwmark": 10,
    "balance-mode": "connection"
  }
}
```

### Notes And Caveats

- Both child connectors receive the same settings. This node is not for separate TCP and UDP destination settings.
- No payload bytes are added or removed, so the node requires no left padding.

## Advanced behavior

### Protocol Selection

The TCP child requires a byte stream. The UDP child requires one complete
datagram per payload. The same selection applies to replies.

On upstream `Init`, the wrapper selects a child from the destination transport
offer. The table applies to each line.

| Destination offer | Result |
| --- | --- |
| TCP | `TcpConnector` |
| UDP | `UdpConnector` |
| Both TCP and UDP on an unpinned destination | `TcpConnector` |
| Unset or invalid | Close the line before socket I/O |

The wrapper sets the exact destination protocol before sending `Init` to the
selected branch. WaterWall records that route on the line. Later changes to
the destination cannot switch transports. A pinned DNS or SOCKS relay
destination must offer exactly one protocol.

To use the UDP child with `PacketsToStream`, set
`PacketsToStream.settings.protocol` to `"udp"`.

With `HeaderServer → TcpUdpConnector`, the HeaderServer setting determines
what its first bytes mean. In protocol mode, byte `6` selects the TCP socket and
`17` selects the UDP socket. In `line-mark` mode the 16-byte header sets only
the mark, so this direct TCP stream uses the TCP socket. A UDP-over-TCP stream
needs a decoder to recover the original datagram boundaries before the UDP child.

## Implementation details

### What It Does

- creates one internal `TcpConnector`
- creates one internal `UdpConnector`
- supplies shared connector settings and one DNS provider to both children

At startup the topology builder stores both children's preparation entries
on the wrapper. The shared DNS provider joins the same chain for lifecycle
callbacks without becoming a third application route.

### Lifecycle And Direction Rules

The wrapper's only custom flow handler is upstream `Init`. It calls
`tunnelSelectUpstreamInit()` with the selected entry. An invalid offer
closes the affected line before either child starts. The default upstream
`Payload` handler follows the selected branch even though the wrapper has
no static `next`. WaterWall tracks pressure along that same branch. `Est` and replies travel downstream.

The wrapper borrows the normal application line and stays active without
private per-line state or a cleanup hook. WaterWall follows the selected
route for normal `Finish` and forced cleanup. Custom DNS transport lines
belong to the resolver or its private head.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainEnd` &#124; `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `false` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4` |
| `layer_group_next_node` | `kNodeLayerNone` |
| `required_padding_left` | `0` bytes |

### UDP splice sending

UDP receives remain ordinary buffers. On an eligible Linux chain, UDP sends accept ordinary data or a real prefix plus a private-pipe body as one datagram to its explicit destination, including empty datagrams. Supported layouts use pipe-to-socket splice. Highly fragmented pipes, or failure to establish a safe fragment bound before sending, use a complete ordinary fallback before socket assembly. Oversized datagrams are rejected without splitting.

Pressure before assembly drops the datagram without a retry queue.
An incomplete splice or failed commit after priming closes the affected
UDP line and its sockets. Other lines keep working. No suffix is retried.

The flag does not bypass platform support, `misc.splice`, packet exclusion, or support from every node in the finalized chain, including all branches and private helpers. No end-to-end zero-copy or measured performance gain is promised.

Both internal connector nodes retain their capability flags. Eligibility includes both branches and inserted helpers, even for a TCP line. Protocol selection and UDP peer routing remain unchanged.
