<!--
Documentation version: 154
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/Bridge.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/Bridge.mdx, and all files must keep the same documentation version.
-->

# Bridge Node

## Overview

`Bridge` links two separate places in the same WaterWall configuration. A pair of `Bridge` nodes forwards line events and payload between each other, effectively stitching two otherwise separate chain segments together.

In practice, `Bridge` is commonly used together with `ReverseClient` and `ReverseServer` so that the reverse side and the local service side can be connected through a named bridge pair.

## Typical placement

`Bridge` is intended to be used as a pair.

A common reverse-tunnel layout is:

- a `Bridge` directly before `ReverseClient` in the client-side layout
- a `Bridge` directly after `ReverseServer` in the server-side layout
- each bridge points at the other by name
- the reverse half of the chain is connected on one side of the pair
- the local service half of the chain is connected on the other side

That is why `ReverseClient` and `ReverseServer` are typically described together with `Bridge`: the bridge pair is what makes it easy to attach the reverse tunnel to another chain segment.


### Reverse-node adjacency rules

When using Bridge with reverse nodes, keep these connections directly adjacent:

- `Bridge -> ReverseClient`
- `ReverseServer -> Bridge`

No node may be inserted in either gap. For example,
`Bridge -> SpeedLimit -> ReverseClient` and `ReverseServer -> SpeedLimit -> Bridge`
are forbidden. Place any additional processing outside these gaps.

Both reverse nodes check these adjacencies during startup. The paired
Bridge must also have a local destination after it for `ReverseClient`, or a
user inlet before it for `ReverseServer`. Put transport and processing nodes
outside the two required gaps. Other Bridge pairs can serve packet paths.

## Minimal practical example

The JSON below is a **node fragment** pair, not a complete config file.
Both `pair` names and any `next` names must resolve inside the same config;
replace the path placeholders with the branches you want to join.

### Configuration Example

Bridge A:

```json
{
  "name": "bridge-a",
  "type": "Bridge",
  "settings": {
    "pair": "bridge-b"
  },
  "next": "some-next-node"
}
```

Bridge B:

```json
{
  "name": "bridge-b",
  "type": "Bridge",
  "settings": {
    "pair": "bridge-a"
  },
  "next": "another-next-node"
}
```


## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this bridge node.

- `type` `(string)`
  Must be exactly `"Bridge"`.

#### `settings`

- `pair` `(string)`
  The name of the other bridge node.

  The name must refer to a different `Bridge` in the same configuration. Each bridge must name the other in `settings.pair`.

## Usage and troubleshooting

### Notes And Caveats

- `Bridge` is intended to be paired with another `Bridge` node.
- The current implementation requires the paired node name to exist in the same configuration.
- `Bridge` adds no buffering, protocol parsing, or transport of its own. It only relays events.
- `Bridge` advertises `kNodeLayerAnything` and registers logical layer equivalence relations between paired instances (`Bridge A prev == Bridge B prev` and `Bridge A next == Bridge B next`). Startup fails if paired bridge nodes are connected to incompatible network layers (e.g. L3 packet on one side and L4 stream on the other).

## Implementation details

### What It Does

- Pairs itself with another node by name.
- Selects a normal stream route or connects two directions on a worker packet line.
- Relays `Init`, `Est`, `Payload` and `Finish`. Normal lines carry pressure
  as state along the selected route. Only worker packet lines relay
  `Pause` and `Resume` events.

This node is a pure relay. It does not create its own transport and it does not parse payload.

### Detailed Behavior

#### Pairing model

Each `Bridge` checks the other node's `pair` setting during construction.
Once all instances exist, each bridge stores its own reference to its peer.
The two branches share line storage and layer constraints. Pairing leaves
the configured `next` links on both sides intact.

#### Event forwarding behavior

On normal lines, `Init` always goes upstream and `Est` returns downstream.
The user Bridge selects the `ReverseServer` immediately before its paired
Bridge. For a local destination, `ReverseClient` starts a separate line
upstream at the paired service Bridge. Payload, pressure and `Finish` follow
the selected route back to the correct creator.

Only a worker packet line changes direction across a Bridge pair. Upstream
events leave through the paired Bridge's previous side. Downstream events
leave through its next side. This includes both directions of `Finish`.

#### Why it helps with reverse tunnels

`ReverseClient` and `ReverseServer` handle reverse-link creation and pairing, but they do not by themselves explain where the "other side" of the local traffic should be attached.

A bridge pair solves that by letting you place:

- one bridge directly before `ReverseClient` or directly after `ReverseServer`, depending on the layout
- its paired bridge on the local-facing chain

and then connect those two places logically through the bridge pair.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainHead` &#124; `kNodeFlagChainEnd` &#124; `kNodeFlagSupportsSplice` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayerAnything` |
| `layer_group_prev_node` | `kNodeLayerAnything` |
| `layer_group_next_node` | `kNodeLayerAnything` |
| `required_padding_left` | `0` bytes |

### Splice support

Both supported payload directions transfer the original buffer and exact line through the paired Bridge with the existing callback direction mapping. Both branches must be eligible for splice. Bridge never acquires ownership of the forwarded line.

Ordinary fallback buffers remain accepted. Splice requires a supported Linux build, `misc.splice` enabled, no packet nodes, and support from every node in the finalized chain. The capability flag does not bypass these checks. No performance improvement is promised without measurement.

Packet configurations of this dual-layer node still do not enable splice.
