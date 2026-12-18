<!--
Documentation version: 153
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/IpOverrider.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/IpOverrider.mdx, and all files must keep the same documentation version.
-->

# IpOverrider Node

## Overview

`IpOverrider` rewrites packet IP addresses as traffic passes through the chain. A single instance can apply independent overrides for upstream and downstream traffic, and for source and destination IP fields within each direction.

This node is a layer-3 packet tunnel. It does not create connections or sockets. It only inspects packets already flowing through the chain and rewrites configured address fields in place.

## Typical placement

`IpOverrider` is useful anywhere in a packet-oriented chain where you want to modify IP headers before handing traffic to the next stage.

Common uses include:

- rewriting both source and destination IPs without chaining multiple `IpOverrider` nodes
- applying different rewrite behavior to upstream and downstream packet flow
- testing or simulating NAT-like address changes inside a WaterWall chain


## Minimal practical example

The JSON below is a **node fragment**, not a complete config file.
Replace the packet addresses and `next` name for your own explicit mapping.
Both directions are independent; this node does not infer inverse NAT rules.

### Configuration Example

```json
{
  "name": "ip-rewrite",
  "type": "IpOverrider",
  "settings": {
    "up": {
      "source-ip": {
        "ipv4": "10.0.0.10"
      },
      "dest-ip": {
        "ipv4": "198.51.100.10"
      }
    },
    "down": {
      "source-ip": {
        "ipv4": "203.0.113.10"
      },
      "dest-ip": {
        "ipv4": "10.0.0.20"
      }
    }
  },
  "next": "next-node-name"
}
```


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"IpOverrider"`.

#### `settings`

Provide at least one rewrite rule in `settings.up` or `settings.down`:

- `settings.up.source-ip`
- `settings.up.dest-ip`
- `settings.down.source-ip`
- `settings.down.dest-ip`

Each rule object must contain its replacement address in `ipv4` (an address
string or array of address strings) or `ipv6` (an address string).

Important note: the current packet rewrite implementation only applies IPv4 changes at runtime. IPv6 values are parsed and stored, but the actual IPv6 header rewrite path is still disabled in code.

The `ipv6` value must be an IPv6 address literal. Empty strings, IPv4 addresses, hostnames, and CIDR notation are rejected.

### Optional `settings` Fields

The root `settings` object may include:

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `chance` | integer from `0` through `100` | `100` | Percentage chance that the node's complete rewrite action applies to an eligible packet. |
| `only120` | boolean | `false` | Restricts the complete rewrite action to IPv4 packets whose total IP length is `120` bytes or less. |

Both options belong directly inside `settings`, alongside `up` and `down`.
`chance` or `only120` inside a nested source or destination rule is invalid;
move it to `settings.chance` or `settings.only120`.

## Usage and troubleshooting

### Notes And Caveats

- The current runtime rewrite path only modifies IPv4 packets.
- IPv6 addresses are parsed and stored, but IPv6 header rewriting is not enabled yet.

## Implementation details

### What It Does

- Rewrites IPv4 source addresses on upstream traffic when configured.
- Rewrites IPv4 destination addresses on upstream traffic when configured.
- Rewrites IPv4 source addresses on downstream traffic when configured.
- Rewrites IPv4 destination addresses on downstream traffic when configured.
- Applies one node-level `only120` size gate before any configured rewrite.
- Applies one node-level `chance` gate before any configured rewrite.
- Updates IPv4 header and TCP/UDP pseudo-header checksums incrementally after a rewrite.

### Detailed Behavior

#### Direction and field selection

One `IpOverrider` instance can hold up to four independent rewrite rules:

- upstream source IP
- upstream destination IP
- downstream source IP
- downstream destination IP

When a packet flows upstream, only the configured upstream rules are checked. When a packet flows downstream, only the configured downstream rules are checked.

If both source and destination rules are configured for the same direction, both are applied to the same packet in that direction.

#### `chance`

`chance` controls how often the complete node action runs. It is evaluated once
per eligible packet, not separately for each source or destination rule:

- `100` always applies the configured rules.
- `0` always forwards the packet unchanged.
- Values from `1` through `99` are percentages.

Each worker and direction has an independent non-cryptographic pseudorandom
percentage gate. Outcomes may occur in runs and approach the configured
percentage over time rather than following a fixed every-N-packets schedule.

In this example, both upstream fields are rewritten together for approximately
25 percent of eligible packets; otherwise neither field is changed:

```json
{
  "name": "probabilistic-ip-rewrite",
  "type": "IpOverrider",
  "settings": {
    "chance": 25,
    "up": {
      "source-ip": {
        "ipv4": "10.0.0.10"
      },
      "dest-ip": {
        "ipv4": "198.51.100.10"
      }
    }
  },
  "next": "next-node-name"
}
```

#### `only120`

`only120` is a size gate for the complete node action. When it is `true`, all
configured rewrites run together for IPv4 packets whose total IP length is
`120` bytes or less. Larger IPv4 packets are forwarded unchanged.

```json
{
  "name": "small-packet-ip-rewrite",
  "type": "IpOverrider",
  "settings": {
    "only120": true,
    "up": {
      "source-ip": {
        "ipv4": "10.0.0.10"
      },
      "dest-ip": {
        "ipv4": "198.51.100.10"
      }
    }
  },
  "next": "next-node-name"
}
```

#### Combining `only120` and `chance`

For every upstream or downstream packet, `IpOverrider` evaluates its root-level
gates before checking any source or destination rule:

- If `only120` is enabled and the IPv4 total length is greater than `120`, the
  complete node action is skipped.
- Otherwise, `settings.chance` is evaluated exactly once for the packet. If the
  chance does not happen, the complete node action is skipped.
- When both gates pass, every configured rule for the packet direction is
  evaluated.

When either gate skips the node action, the packet is forwarded unchanged,
IPv4 address-array cursors are not advanced, and this node does not request
checksum recalculation.

#### Packet flow behavior

`IpOverrider` does not terminate the chain and does not buffer packets.

- upstream payload is rewritten in place and then forwarded to the next node
- downstream payload is rewritten in place and then forwarded to the previous node
- the worker packet line carries `Init`, `Est`, `Pause`, `Resume` and `Finish` in the received direction

If no rule exists for a given direction, packets in that direction simply pass through unchanged.

#### Checksum behavior

When an IPv4 address rewrite is applied, `IpOverrider` updates the IPv4 header checksum incrementally in place. For TCP and enabled UDP packets, it also applies the corresponding IPv4 pseudo-header checksum delta. A disabled (zero) UDP checksum remains zero. The node does not request a full-packet checksum recalculation for its own rewrite, and preserves any pre-existing checksum recalculation request.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagNone` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer3` |
| `layer_group_prev_node` | `kNodeLayerAnything` |
| `layer_group_next_node` | `kNodeLayerAnything` |
| `required_padding_left` | `0` bytes |
