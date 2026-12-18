# Template Node

## Overview

`Template` is the starter tunnel skeleton used for building new Waterwall tunnels.

In its current form it is just a pass-through node:

- upstream callbacks are forwarded to the next tunnel
- downstream callbacks are forwarded to the previous tunnel
- it has no real state, no JSON settings, and no payload transformation

This folder is mainly for developers, not for production use.

### Developer Notes

If you use this folder as the base for a new tunnel, remember the core Waterwall rules:

- forward upstream with `tunnelNextUpStream*` and downstream with `tunnelPrevDownStream*`
- initialize local state in upstream `Init` before calling out
- on received `Finish`, clear the slot and forward once away from the sender
- on a local error, call `tunnelCloseFrom(t, line, templateLinestateDestroy)` and return
- a flow callback protects its own line. At a separate callback root, retain the line if continuing, check survival and use `lineCanStartWork(line, t)` before independent work
- if your tunnel prepends bytes, update `required_padding_left` in `instance/node.c`

## Typical placement

You normally do not place `Template` in a real deployment.

Instead, you copy or rename it when creating a new tunnel implementation and then replace the stub behavior with real logic.

If you do instantiate it as-is, it behaves like a no-op relay in the chain.

## Minimal practical example

Development skeleton node fragment; `next-node` is the neighboring tunnel you implement or configure. This is not a production feature.

### Configuration Example

```json
{
  "name": "template-node",
  "type": "Template",
  "next": "next-node"
}
```

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"Template"`.

#### `settings`

There are no tunnel-specific settings in the current implementation.

## Usage and troubleshooting

### What It Does

- Shows the standard Waterwall tunnel file layout.
- Wires all normal callbacks in `instance/create.c`.
- Provides stub tunnel state and line state structs.
- Forwards every lifecycle and payload callback unchanged.

### Notes And Caveats

- `Template` is scaffolding, not a feature tunnel.
- As currently implemented it adds no buffering, framing, protocol handling, or stateful behavior.

## Implementation details

### Detailed Behavior

#### Current callback behavior

The current files are intentionally minimal:

- upstream `Init` calls `tunnelNextUpStreamInit()`
- upstream `Payload` calls `tunnelNextUpStreamPayload()`
- upstream `Finish` calls `tunnelNextUpStreamFinish()`
- upstream `Pause` and `Resume` forward unchanged

And in the other direction:

- downstream `Est` calls `tunnelPrevDownStreamEst()`
- downstream `Payload` calls `tunnelPrevDownStreamPayload()`
- downstream `Finish` calls `tunnelPrevDownStreamFinish()`
- downstream `Pause` and `Resume` forward unchanged

This Layer 4 relay borrows its line. It never uses the packet-only callback
directions. The example lists the normal callbacks so their directions are
visible. In a concrete node, inherit unchanged forwarding handlers from
`tunnelCreate()`. The dispatcher queues reversals and calls to other lines.
Keep prepared state available until the receiving `Init` runs or is canceled.

#### State layout

Both state structs contain only placeholder fields:

- `template_tstate_t`
- `template_lstate_t`

The helper and line-state files are also just stubs.

Current defaults:

- `required_padding_left = 0`
- no JSON parsing
- no tunnel-specific start or prepare behavior

#### Stop lifecycle

The framework supplies no-op lifecycle-v2 callbacks by default. A tunnel that
starts producers closes their admission without waiting in `onQuiesceRequest`,
detaches worker-affine timers and watchers in `onWorkerQuiesce`, and joins direct
external callback roots in `onQuiesceWait`. `onWorkerStop` drains owned lines;
main-thread `onStop` releases remaining shared resources after every worker is
drained. Each stage receives an explicit lifecycle context.

#### Why this folder matters

The useful part of `Template` is the project structure it demonstrates:

- `instance/` for construction, destruction, indexing, chaining, prepare, and start hooks
- `upstream/` for upstream lifecycle and payload callbacks
- `downstream/` for downstream lifecycle and payload callbacks
- `common/` for shared helpers and line-state utilities
- `include/` for exported structure definitions

That layout matches the rest of the Waterwall tunnels directory.

### Node Metadata

Source-backed metadata from `instance/node.c`:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagNone` |
| `can_have_prev` | `true` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4` |
| `layer_group_next_node` | `kNodeLayer4` |
| `required_padding_left` | `0` bytes |
