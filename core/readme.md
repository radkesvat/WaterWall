<!--
Documentation version: 165
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/01-getting-started/tutorial-part1.mdx, and both English files must keep the same documentation version. User-facing behavior changes should also update WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/01-getting-started/tutorial-part1.mdx.
-->

# Core Settings

## Overview

`core.json` is the startup configuration file read by the Waterwall executable.
It configures process-wide behavior: which node config files are loaded, where
logs are written, how many workers are created, which runtime memory profile is
used, and how the shared async DNS resolver should behave.

The core file does not define tunnels directly. Tunnel chains are loaded from the
paths listed in `configs`.

## Core JSON Input

With no startup option or environment override, Waterwall keeps its original
behavior and reads `./core.json` from the process working directory.

Use any one of these equivalent command-line forms to select another source:

```text
-c:PATH
--c:PATH
-config:PATH
--config:PATH
config:PATH
```

The colon is required. `PATH` may be relative to the process working directory
or absolute. The special value `stdin` reads the core JSON from standard input:

```bash
./Waterwall --config:/etc/waterwall/core.json
./Waterwall --config:stdin < core.json
```

The `WW_CORE_JSON_INPUT` environment variable accepts the same path or `stdin`
value. Input selection follows this precedence:

```text
CLI option > WW_CORE_JSON_INPUT > ./core.json
```

Selecting a core input does not change the process working directory. Relative
paths inside `core.json`, including entries in `configs`, therefore remain
relative to the directory where Waterwall was started rather than to the
selected core file's directory.


`core.json` must be strict JSON without `//` comments. Comment stripping and
variable substitution apply to node config files, not the core settings parser.

## Minimal Practical `core.json`

This is a complete core file. Create the listed `config.json` with a node chain
before launching; paths are relative to your working directory. See the
[working TCP forward](../WaterWall-Docs/docs/01-getting-started/tutorial-part3.mdx#simple-tcp-forward).

```json
{
  "log": {
    "path": "log/",
    "core": {
      "loglevel": "INFO",
      "file": "core.log",
      "console": true
    },
    "network": {
      "loglevel": "INFO",
      "file": "network.log",
      "console": true
    },
    "dns": {
      "loglevel": "INFO",
      "file": "dns.log",
      "console": true
    },
    "internal": {
      "loglevel": "INFO",
      "file": "internal.log",
      "console": true
    }
  },
  "misc": {
    "workers": 4,
    "ram-profile": "server",
    "mtu": 1500,
    "try-enabling-bbr": true,
    "libs-path": "libs/"
  },
  "dns": {
    "domain-strategy": "prefer-ipv4"
  },
  "configs": [
    "config.json"
  ]
}
```


## Verify the setup

Run from the directory containing `core.json` after creating the node file:

```bash
./Waterwall
```

Use the [installation check](../WaterWall-Docs/docs/01-getting-started/installation.mdx#minimal-test-chain) to exercise
the listener and connector. Startup errors and the `core`, `network`, and `dns`
logs identify configuration, connection, and resolver problems.

## What to Tune First

Start with only these values:

| Goal | Field |
| --- | --- |
| Run the right chains | [`configs`](#configs) |
| Control CPU usage | [`misc.workers`](#misc) |
| Choose server/client memory behavior | [`misc.ram-profile`](#ram-profile) |
| Make logs useful | [`log.network.loglevel`](#log), [`log.dns.loglevel`](#log) |
| Prefer IPv4 or IPv6 | [`dns.domain-strategy`](#dnsdomain-strategy) |
| Use known resolvers | [`dns.servers`](#search-and-source-options) |

Leave advanced DNS options alone until you have a specific reason to change
them. The defaults are intentionally conservative for ordinary deployments.

## Common Startup Mistakes

| Mistake | Result | Fix |
| --- | --- | --- |
| `core.json` contains `//` comments | JSON parse error | Remove comments from `core.json`. |
| `configs` is missing or empty | Startup fails | Add at least one config file path. |
| A `configs` path is relative to the wrong directory | Config file cannot be read | Start WaterWall from the intended working directory or use correct paths. |
| `domain-strategy` is at the root | Startup fails | Move it to `dns.domain-strategy`. |
| `dns` is not an object | Startup fails | Use an object or omit `dns`. |
| `dns.flags` has an unknown name | Startup fails | Use one of the documented flag names. |
| `misc.ram-profile` has a typo | Startup fails | Use `server`, `client`, `client-larger`, `minimal`, or `ultralow`. |
| Too many workers | Value is reduced to `254` | Use a realistic worker count. |


## Configuration

### Top-Level Options

| Option | Type | Required | Description |
| --- | --- | --- | --- |
| `configs` | array of strings | yes | List of Waterwall node config files to parse and run. |
| `log` | object | no | Logger paths, files, levels, and console output settings. |
| `misc` | object | no | Runtime worker, memory, MTU, and tunnel library settings. |
| `dns` | object | no | Shared async DNS resolver options and default domain strategy. |
| `windows-kill-switch` | boolean | no | Set to `true` to arm the machine lock before the packed Windows runtime starts. Defaults to `false`. |

`domain-strategy` is not valid as a top-level option. Configure it as
`dns.domain-strategy`.

### `configs`

`configs` must be a non-empty array. Each string is a config file path that the
node manager will parse after the core runtime is initialized.

Example:

```json
{
  "configs": [
    "server.json",
    "reverse.json"
  ]
}
```

The paths are passed to the config loader as written. In normal deployments they
are relative to the process working directory.

### `windows-kill-switch`

This Windows lab feature requires a packed launcher built with
`WW_ENABLE_WINDOWS_KILL_SWITCH=ON`. Set the Boolean in the core configuration.

```json
{
  "configs": ["reality.json"],
  "windows-kill-switch": true
}
```

The runtime looks across all files in `configs` for an owned `TunDevice` whose
configured routes cover all of IPv4. With one eligible device, selection is
automatic. If several qualify, set `"windows-kill-switch-owner": true` inside
the `settings` of exactly one of them. All nodes in the runtime share its
approved physical IPv4 uplink permission. [TunDevice settings](https://github.com/radkesvat/WaterWall-Docs/blob/main/docs/02-noderefs/TunDevice.mdx)

With `true`, the launcher arms the host-wide lock before the runtime reads
the node files. A protected launch automatically replaces a verified protected
run. Physical traffic remains blocked during the handoff, and tunnel traffic
can pause while the new run starts. Omitting the setting or using `false` starts
an ordinary run with the firewall policy already in effect.

On normal close, WaterWall removes its rules after its runtime and helpers exit
and its recorded adapters disappear. A handled startup failure, including a
missing or ambiguous TUN owner, also clears the lock once the launcher confirms
cleanup of the run it owns. Other firewall policies retain their effect. A crash or an unverified
shutdown can leave WaterWall's lock in place. The next protected launch
reconciles it. You can also use `Waterwall.exe --kill-switch-unlock` from a local
elevated console after the protected run has stopped.

Use `Waterwall.exe --kill-switch-status` to query the lock without reading
configuration. If another filter still uses WaterWall's sublayer after cleanup,
WaterWall preserves that filter and reports `incomplete` with a failure exit.
[Windows lifecycle and qualification](tools/windows_launcher/LIFECYCLE.md#windows-kill-switch)

### `log`

The `log` object controls the four process loggers:

| Logger | Purpose |
| --- | --- |
| `internal` | Low-level/internal Waterwall logs. |
| `core` | Core startup, config parsing, and runtime manager logs. |
| `network` | Network and tunnel runtime logs. |
| `dns` | Async DNS resolver logs. |

Each logger object accepts:

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `loglevel` | string | `"INFO"` | Minimum log level written by this logger. |
| `file` | string | logger-specific | File name under `log.path`. |
| `console` | boolean | `true` | Whether this logger also writes to console output. |

`log.path` is the base directory used to build log file paths. Waterwall creates
this directory during startup if needed.

All file loggers share one private writer thread, started lazily by the first
queued file write. It is not a WaterWall worker and has no worker ID or event
loop. Each logging worker uses a 64 KiB ring shared by all its file destinations;
non-worker callers share a 256 KiB ring. Storage is allocated lazily and is
bounded by the worker limit (at most about 16 MiB of ring storage). A disk
stall delays all file sinks, not ordinary
network-worker file submissions. Full rings drop records, with counts reported
in the corresponding file. Records keep their order within each producer and
destination, not necessarily across workers. Built-in file-only loggers format
message arguments on the producer, but fill timestamp fields on the consumer.
The consumer shares a local-clock sample across up to 64 records, using the same
calendar date for timestamps and daily rotation. A stalled sink can delay
timestamps beyond the original event time. Console and custom handlers retain
caller-time timestamps, and already-formatted file writes retain their bytes.
Changing a file path drains accepted records and
temporarily refuses submissions to that destination.

Console output remains synchronous. FATAL messages drain pending records and
write through on the calling thread, flushing their destination even when
ordinary file flushing is disabled. Explicit synchronization and shutdown can
also wait for storage. If the writer cannot start, the caller falls back to a
synchronous write. File open, write, flush and close failures are reported
directly to stderr, at most once every five seconds per logger for ordinary
failures (with a count of suppressed error events in the next report). A
failed stream is closed; subsequent records can reopen it, but uncertain
partial writes are not replayed. Failed FATAL writes bypass the rate limit
and attempt the original diagnostic on stderr, even for file-only loggers.
Neither this fallback nor file flushing guarantees delivery to broken or
stalled storage. Pending non-FATAL records can be lost on immediate exit or
a crash.

Defaults:

| Option | Default |
| --- | --- |
| `log.path` | `"log/"` |
| `log.internal.loglevel` | `"INFO"` |
| `log.internal.file` | `"internal.log"` |
| `log.internal.console` | `true` |
| `log.core.loglevel` | `"INFO"` |
| `log.core.file` | `"core.log"` |
| `log.core.console` | `true` |
| `log.network.loglevel` | `"INFO"` |
| `log.network.file` | `"network.log"` |
| `log.network.console` | `true` |
| `log.dns.loglevel` | `"INFO"` |
| `log.dns.file` | `"dns.log"` |
| `log.dns.console` | `true` |

Accepted log level strings are:

```text
VERBOSE, DEBUG, INFO, WARN, ERROR, FATAL, SILENT
```

The logger uppercases the configured value before applying it.

To show all log levels for one run, add `--verbose`:

```bash
./Waterwall --verbose
./Waterwall --verbose --config:/etc/waterwall/core.json
```

Equivalent aliases are `--log`, `-log`, `-verbose`, `--showlog`, `-showlog`, and
`--debug-log`. Specify only one spelling per run.

This enables console output and sets `internal`, `core`, `network`, and `dns` to
`VERBOSE`, overriding their `loglevel` and `console` settings even when logging is
`SILENT`. Enabled log files also receive the additional messages. File paths and
disabled file outputs still follow the configuration. The override is applied in
memory before logger initialization and does not rewrite `core.json`. `-v` still
prints the version. Specify `--verbose` once; it cannot be combined with a version
or Windows recovery request.

Example:

```json
{
  "log": {
    "path": "logs/",
    "core": {
      "loglevel": "DEBUG",
      "file": "core.log",
      "console": true
    },
    "network": {
      "loglevel": "INFO",
      "file": "network.log",
      "console": false
    }
  }
}
```

Omitted logger objects use their defaults.

### `misc`

The `misc` object controls process-wide runtime settings.

Every field below has a real default, and those defaults apply whether `misc` is
an empty object or absent entirely. Keeping the block explicit is still good
practice, but an omitted one no longer leaves `mtu` or `ram-profile` unusable.

A `misc` that is present but is not an object - `"misc": []`, say - is a
configuration error rather than a synonym for absent. Treating the two alike
meant every field the block was meant to carry silently reverted.

Invalid values are refused rather than replaced: a wrong type, a fractional
number, or a number outside the documented range terminates startup with the
field named. Silently substituting a default would run the whole topology at a
setting nobody chose. This applies to every field in the table, not only to
`mtu` and `ram-profile`.

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `workers` | integer | CPU core count | Number of worker threads. Must be a whole number in the signed 32-bit range when present. Within that range, values less than or equal to `0` mean "as many as this machine has" and values above `254` are reduced to `254`. |
| `ram-profile` | string or integer | `"server"` | Memory sizing profile for pools and profile-aware node defaults. A number must be a whole number in `0..6`; `0` and `1` are legacy aliases for the smallest profile. |
| [`line-close-timeout-ms`](#line-close-timeout-ms) | integer | By [RAM profile](#ram-profile) | Total time allowed for one normal line to close. An explicit value from `1` to `4294967295` overrides the profile. |
| `mtu` | integer | `1500` | Construction-time default for per-node MTUs. Must be a whole number in `68..65535` - RFC 791's minimum IPv4 MTU up to what the field can hold. |
| `splice` | boolean | `true` | Allow splice on eligible stream chains. `false` disables splice for every chain. Platform support and support from every node are still required; packet chains remain ineligible. |
| `tcp-tune` | boolean | `true` on Linux; `false` otherwise | Best-effort startup tuning for TCP socket-buffer limits and, with `splice` enabled, RAM-based TCP memory thresholds. |
| `tcp-stack-receive-budget` | integer | By [RAM profile](#ram-profile) | Per-worker userspace TCP receive-window target. An explicit value takes precedence. Use `0` to disable adaptation or a whole byte count from `65536` to `1073741824`. |
| `lwip-memory-budget` | integer | By [RAM profile](#ram-profile) | Process-wide byte ceiling for growable userspace stack pools and charged retained packet storage. Accepts whole numbers from `1048576` to the smaller of the platform's `SIZE_MAX` and `9223372036854775807`. |
| `lwip-max-tcp-flows` | integer | `655360` | Process-wide maximum TCP connection-state objects, including handshakes and closing connections. |
| `lwip-max-udp-flows` | integer | `65536` | Process-wide maximum UDP connection-state objects. |
| `lwip-max-tcp-listeners` | integer | `1024` | Process-wide maximum userspace TCP listener objects. |
| `lwip-max-tcp-segments` | integer | `1048576` | Process-wide maximum TCP segment objects used by send, retransmit and receive queues. |
| `lwip-max-rx-wrappers` | integer | `262144` | Process-wide maximum wrappers retaining input packet storage. |
| `lwip-max-ooseq-pbufs` | integer | By [RAM profile](#ram-profile) | Per-connection maximum out-of-order packet buffers a userspace TCP receiver keeps while waiting for a gap to fill. An explicit whole number from `1` to `256` takes precedence. |
| `try-enabling-bbr` | boolean | `true` on Linux; `false` otherwise | Linux-only best-effort startup attempt to enable TCP BBR. |
| `libs-path` | string | `"libs/"` | Directory used when loading external tunnel libraries. |

Core `misc.mtu` is only a construction-time seed. Each MTU-consuming node validates
and stores its own immutable value. Node overrides do not change core state or
other nodes, and this default is neither one enforced MTU for all nodes nor a
measured path MTU.


On Linux, automatic worker sizing uses the online logical CPU count from
`get_nprocs()`, excluding configured CPUs that are offline.

Recommended example:

```json
{
  "misc": {
    "workers": 4,
    "ram-profile": "server",
    "mtu": 1500,
    "splice": true,
    "tcp-tune": true,
    "lwip-max-tcp-flows": 655360,
    "lwip-max-udp-flows": 65536,
    "lwip-max-tcp-listeners": 1024,
    "lwip-max-tcp-segments": 1048576,
    "lwip-max-rx-wrappers": 262144,
    "try-enabling-bbr": true,
    "libs-path": "libs/"
  }
}
```

On Linux, keeping both `splice` and `tcp-tune` enabled is recommended for
supported stream chains to benefit from splice and the intended startup TCP tuning.

Set `"splice": false` to use ordinary read/write buffers throughout the TCP
adapters. This startup setting applies to every chain, including chains with
internally inserted nodes. Omitting it, including when `misc` is empty or absent,
defaults to `true`; a non-boolean value is a configuration error.

On supported Linux builds, enabled splice also makes a best-effort startup
request to raise `fs.pipe-user-pages-soft` to the 512 MiB splice budget converted
to system pages, capped by `fs.pipe-user-pages-hard` when that limit is nonzero.
These settings apply system-wide to each user's pipe usage. WaterWall preserves
an unlimited soft limit (`0`) and any soft limit already at or above the target;
lack of permission or another failure does not stop startup. It never changes
the hard limit or `fs.pipe-max-size`, or writes persistent sysctl configuration.
A successful increase remains in effect after exit.

After every startup configuration's chains are finalized, and before prepare/start
hooks or producers run, WaterWall allocates complete splice buffers with their
fixed maximum required padding and full-sized 1 MiB pipes, up to a process-wide
512 MiB capacity budget. The number of pipes is also capped
at `floor((RLIMIT_NOFILE.soft - open_descriptors) / 8)`: each pipe has two
descriptors, so inventory uses at most one quarter of the remaining descriptor
allowance, leaving the rest for configuration and runtime resources. The
`/proc/self/fd` count includes its temporary scan descriptor
conservatively; an unavailable limit or scan leaves the inventory empty. Kernel
limits and allocation failures can reduce the acquired inventory further.
Startup logs the actual pipe count and capacity. This is a pipe-capacity budget,
not a reservation of 512 MiB of physical payload memory.

Each worker caches up to eight unused splice buffers. An empty local cache draws
from the shared master. If both are empty, checkout returns NULL and callers
normally fall back to ordinary buffers, even if other worker caches retain pipes. Healthy pipes are retained until shutdown; traffic
never creates replacement pipes, grows them, or accepts smaller pipes. An
unusable pipe is retired without replacement. Setting `splice` to `false` skips
both pipe-limit tuning and inventory allocation.

When `try-enabling-bbr` is true on Linux, Waterwall checks the current TCP
congestion control, configures `net.core.default_qdisc=fq` when needed, and
applies `net.ipv4.tcp_congestion_control=bbr`. Writing the congestion-control
setting lets Linux load the `tcp_bbr` module when it is available. These live
sysctl changes require permission to write the settings, and module loading
requires `CAP_NET_ADMIN` in the relevant network namespace; running as root is
the usual arrangement. Failures are reported in the core log. Waterwall does
not install kernels, persist settings in `/etc/sysctl.conf`, or replace
queueing disciplines already attached to network interfaces.

#### `tcp-tune`

`tcp-tune` defaults to `true` on native Linux and `false` on other platforms,
including Android and Cygwin. Omitted or empty `misc` blocks use the same default.
Only a JSON boolean is accepted. Set `"tcp-tune": false` to skip this core startup
phase. The RAM-based `tcp_mem` tuning requires `splice` to be enabled as well.
`try-enabling-bbr` remains independent. On other platforms, explicit `true` is
accepted but performs no tuning.

After runtime logging is ready and before loading node configurations, WaterWall
checks each of `net.core.rmem_max`, `net.core.wmem_max`, `net.ipv4.tcp_rmem`,
and `net.ipv4.tcp_wmem` when `tcp-tune` is enabled. If a maximum is below
16 MiB, WaterWall sets the scalar to `16777216` bytes or the TCP triple to
`4096 8388608 16777216` bytes, depending on the setting. The last number in
each TCP triple is its maximum. WaterWall leaves any setting with a maximum
of at least 16 MiB as it is and reads back each changed setting to verify it.
These checks run with or without splice.

When both `tcp-tune` and `splice` are enabled, WaterWall also tries to
increase the system-wide `net.ipv4.tcp_mem` thresholds using total host
physical RAM and the system page size. Setting `"splice": false` skips this step. With
`unit = floor(floor(total_ram_bytes / page_size) / 40)`, the target is
`3 * unit`, `4 * unit`, `6 * unit` pages. This preserves the `3:4:6` ratio:
approximately 7.5% of RAM for leaving pressure mode, 10% for entering it,
and 15% for the maximum TCP-accounting threshold, rounded down. These values do not
preallocate memory and do not override cgroup limits.

WaterWall reads the current triple first and preserves it if any target value
would lower an existing threshold. A changed triple is read back before success
is logged. Invalid or unavailable memory/page-size information, unreadable
settings, failed writes, and verification failures are nonfatal. This host-wide
target does not use the RAM profile, current free RAM, or a container's memory
quota.

This phase does not change `net.core.netdev_max_backlog` or `net.core.somaxconn`.
A chain containing either MuxClient or MuxServer activates TcpListener's and
TcpConnector's 16 MiB send/receive defaults for omitted options, independently of
`tcp-tune` or sysctl success. Without a Mux node, omitted options use kernel defaults.
Explicit `large-send-buffer` and `large-recv-buffer` settings always take precedence,
including connector destination overrides.

Failures log a warning; permission denial or a missing `sysctl` never fails
startup. Successful writes change the live kernel settings and are not restored
on exit. WaterWall does not persist them in `/etc/sysctl.conf`.

RawSocket's separate tuning batch, controlled by `skip-sysctl`, tunes backlogs and
other TCP parameters.

#### Userspace stack capacity (`lwip-*`)

`ConnectionToPackets` and `PacketsToConnection` share the byte budget and pool
object limits across every worker and node instance in the process. Configure
them in `core.json`. Changes take effect when WaterWall restarts. The five object limits accept
whole numbers in `1..4294967295`; `0`, fractions, strings and other invalid values
stop startup. TCP, UDP and listener defaults shown above are for the standard
build; a custom build can supply different defaults. Explicit core settings take
precedence.

Pools acquire storage as demand grows. WaterWall does not reserve the entire
byte budget or preallocate every allowed object at startup.
The memory budget charges allocated pool storage, its headers
and alignment, storage held in worker caches, CTP packet-handoff storage in both
directions, and PTC input buffers while their custom pbuf retains them. Application
pending/ACK queues and receive staging after pbuf ownership ends have separate
limits. Idle cached pool storage stays charged until reclaimed. TCP segments,
payload blocks and packet buffers compete for the same budget.

Within a byte budget `B`, the allocator keeps `R = min(1048576, floor(B / 16))`
bytes of headroom for recovery traffic. Ordinary data and its caches can use at
most `B - R`; only eligible validated TCP ACK/RST packets with no payload and
TCP ACK/RST/keepalive output can use the separate recovery allocation path. This
lets acknowledgements release queued send data when ordinary capacity is full.
The headroom is inside the configured budget and is not preallocated memory or
an additional allowance. Recovery traffic remains bounded and can also be
refused when its own headroom is exhausted.

The RX-wrapper limit `L` includes recovery slots: when `L > 1`,
`min(256, max(1, floor(L / 16)))` slots are kept for recovery; `L = 1` has no
reserved slot. With the default `262144`, ordinary admission can use `261888`
wrappers and recovery can use `256`. CTP also keeps 1 MiB and 256 allocations
inside its existing per-instance 16 MiB/4096-allocation handoff limit, leaving
15 MiB/3840 for ordinary handoffs. Packet input and handoff try ordinary admission
first and fall back to these reserves only for eligible recovery packets.
SYN, FIN and application data remain subject to ordinary capacity.

The byte budget and object limits apply together: raising the TCP flow limit
cannot guarantee that the byte budget has room for those flows and their traffic.
The budget is not a process RSS cap; other nodes, line state, unrelated buffers,
allocator overhead and native kernel resources consume additional memory. Keep
headroom for them and for the host or container's memory allowance. A configured
capacity refusal remains recoverable through the affected protocol's admission,
retry or backpressure path; actual heap allocation failure remains fatal.

Size for simultaneous flows, not registered users. For example, 1,000 users with
20 simultaneous TCP connections need at least 20,000 TCP states plus headroom
for handshakes and connections still closing. Flow limits are shared rather than
multiplied by `workers`. Segment and wrapper demand depends on traffic, packet
sizes and queue pressure, so validate the intended workload before raising caps.
Existing per-flow queue and handoff limits remain bounded independently.

To inspect capacity, grant an APIServer client the `stack-stats` operation on a
`ConnectionToPackets` or `PacketsToConnection` instance and send the JSON body
`{}`. The read-only result describes the entire process: current and peak reserved
bytes, retained input charges, recovery headroom and its current use/refusals,
byte-budget refusals, per-pool limits, allocated and held objects, peak held
objects, count/byte refusals, and source-port usage. Recovery bytes are included
in the reported total reserved bytes, not added to them.
`held` includes free objects reserved in worker caches; it is not a live-connection
count. Byte totals and cumulative counters are decimal strings. The node
references describe the operation and its API limits.

`lwip-max-ooseq-pbufs` limits the out-of-order queue on each TCP connection.
The [RAM profile](#ram-profile) sets the default. When an earlier packet is late,
later packets wait in this queue. At 150 Mbit/s with 1460-byte segments, about
61 packets can arrive during a 5 ms delay and 245 during a 20 ms delay. lwIP
drops data beyond the limit, which the sender has to retransmit. In
`PacketsToConnection`, each queued packet holds one RX wrapper. At a configured
limit of 256, about 1000 connections with full queues use up the default pool.

`tcp-stack-receive-budget` remains a separate per-worker advertised-window target;
it does not enlarge the allocator budget. `tcp-tune` controls native kernel
settings. A `TunDevice -> PacketsToConnection` chain still uses these lwIP limits.

#### `line-close-timeout-ms`

The first accepted close starts one deadline for that normal line. It covers
time spent waiting for earlier uploads, a reply, or a writer to drain. Every
hop uses the remaining time. Traffic and later close requests never extend it.
At expiry WaterWall stops delivery and cancels outstanding work on that line.
An idle line can be reclaimed on the next worker sweep.

| Profile | `ram-profile` | Default milliseconds |
| --- | --- | ---: |
| S1 | `"minimal"`, `"ultralow"`, `0` or `1` | 60000 |
| S2 | `2` | 90000 |
| M1 | `"client"` or `3` | 150000 |
| M2 | `"client-larger"` or `4` | 240000 |
| L1 | `5` | 390000 |
| L2 | `"server"`, `6` or omitted | 600000 |

Set a positive JSON integer in milliseconds to override the profile on every
worker. Values from `1` through `4294967295` apply exactly. Zero, decimal or
exponent notation, strings, booleans and null stop startup. Omitting `misc`,
leaving it empty or omitting both settings selects 600000 ms.

This fragment allows two minutes and keeps the remaining server defaults.

```json
{
  "misc": {
    "ram-profile": "server",
    "line-close-timeout-ms": 120000
  }
}
```

Connection attempts, DNS, handshakes and inactivity can still time out
earlier. A detached socket or an independent session keeps its own deadline.
A Mux child closing does not start a deadline for its parent or siblings.
Shared worker packet lines live until chain destruction.

#### `ram-profile`

String values:

| Value | Meaning |
| --- | --- |
| `"server"` | Larger server-side pool profile. |
| `"client"` | Generic client-side profile. |
| `"client-larger"` | Larger client-side profile. |
| `"minimal"` | Minimal memory profile. |
| `"ultralow"` | Alias of `"minimal"`. |

Integer values are also accepted:

| Value | Profile | Default TCP receive-window target per worker | Default out-of-order buffers per TCP connection | TCP delivery headroom per bridge connection |
| --- | --- | ---: | ---: | ---: |
| `0` or `1` | S1 memory profile | 2 MiB | 32 | 2 MiB |
| `2` | S2 memory profile | 8 MiB | 32 | 2 MiB |
| `3` | M1 memory profile | 16 MiB | 32 | 4 MiB |
| `4` | M2 memory profile | 64 MiB | 64 | 8 MiB |
| `5` | L1 memory profile | 256 MiB | 64 | 12 MiB |
| `6` | L2 memory profile | 512 MiB | 64 | 16 MiB |

The whole process shares one `lwip-memory-budget`. It defaults to **512 MiB**
for profiles `0` through `4`, **1 GiB** for `5` and **2 GiB** for `6` (`"server"`).
Omitting both settings selects `"server"` and 2 GiB. An explicit byte count
overrides the profile. For example, `"lwip-memory-budget": 536870912` caps
the stack at 512 MiB even on `"server"`.

Both [MuxClient](../tunnels/MuxClient/description.md#ram-profile-defaults) and
[MuxServer](../tunnels/MuxServer/description.md#ram-profile-defaults) use this profile for
`max-children`, receive and write budgets, write thresholds and detached queue
limits. Each explicit node setting overrides its own default. Advertised
Credit Mux limits depend on the receiving endpoint's settings. Each parent
has separate budgets, so total memory use also depends on the number of
active parents and workers.

### `dns`

The `dns` object configures the shared c-ares based async resolver used by
workers, plus Waterwall's default domain address selection strategy for connector
nodes.

If `dns` is omitted or empty, the resolver uses Waterwall's c-ares defaults and
`dns.domain-strategy` defaults to `"prefer-ipv4"`.
The default flags are `["edns", "stayopen"]`, enabling EDNS and reuse of idle
DNS connections.

#### `dns.domain-strategy`

`domain-strategy` controls how connector nodes choose an address when a domain
resolves to IPv4 and/or IPv6 records.

This value supplies the default address preference for connectors and other
consumers that inherit it. Configure a node's own preference with
`settings.dns-behaviour.strategy`. A weighted `TcpConnector` destination may use
`"dns-behaviour": {"strategy": "only-ipv4"}` to override only that preference;
lookup enablement and DNS transport remain node settings.

Valid string values:

| Value | Behavior |
| --- | --- |
| `"prefer-ipv4"` | Choose the first IPv4 address if one is returned; otherwise fall back to the first IPv6 address. This is the core default. |
| `"prefer-ipv6"` | Choose the first IPv6 address if one is returned; otherwise fall back to the first IPv4 address. |
| `"only-ipv4"` | Use only IPv4 results. If no IPv4 address is returned, resolution is treated as unusable for that connection. |
| `"only-ipv6"` | Use only IPv6 results. If no IPv6 address is returned, resolution is treated as unusable for that connection. |
| `"accept-dns-returned-order"` | Accept the first usable address in the order returned by DNS. |

Legacy integer values are also accepted:

| Value | Strategy |
| --- | --- |
| `0` | `accept-dns-returned-order` |
| `1` | `prefer-ipv4` |
| `2` | `prefer-ipv6` |
| `3` | `only-ipv4` |
| `4` | `only-ipv6` |

Example:

```json
{
  "dns": {
    "domain-strategy": "prefer-ipv4"
  }
}
```

Do not place `domain-strategy` directly in the root object:

```json
{
  "domain-strategy": "prefer-ipv4"
}
```

That form is rejected. Use `dns.domain-strategy`.

#### Resolver Timing and Cache Options

| Option | Type | Default | Validation | Description |
| --- | --- | --- | --- | --- |
| `timeout-ms` | integer | `1000` | greater than `0` | Initial per-attempt timeout base in milliseconds, before c-ares has enough response history for that server. |
| `max-timeout-ms` | integer | `5000` | greater than `0` | Maximum timeout for one attempt, including retries; not a total lookup deadline. |
| `tries` | integer | `5` | greater than `0` | Number of DNS query tries for each server. |
| `query-cache-max-ttl` | integer | `1800` | greater than or equal to `0` | Maximum TTL, in seconds, for the resolver query cache. |

After three responses from a DNS server, c-ares uses five times its average
response time as the timeout base, normally with a 250 ms minimum and capped by
`max-timeout-ms`. Each additional round through the servers doubles the base,
with random jitter and the same cap. `timeout-ms` is an initial value, not a
minimum wait or a total lookup deadline. A fast local caching resolver can
therefore get only 250 ms on its first attempt, even for a name it must look up
upstream.

For illustration, measurements with one previously fast DNS server and otherwise
default timing settings gave about 5–7 seconds before timeout with `tries: 5`,
compared with 0.5–0.75 seconds with `tries: 2`. With no response history and a
server that never answered, `tries: 5` gave about 12–14 seconds. These are measured
examples, not guaranteed limits. Random jitter, server count, response history,
and search domains can change the total lookup time.

A lookup that completes successfully does not wait for unused retries. More
tries can keep requests and pending connections around longer when DNS is
unavailable. An explicit `dns.tries` setting overrides the default.

Example:

```json
{
  "dns": {
    "timeout-ms": 750,
    "max-timeout-ms": 3000,
    "tries": 5,
    "query-cache-max-ttl": 600
  }
}
```

#### Resolver Behavior Options

| Option | Type | Validation | Description |
| --- | --- | --- | --- |
| `ndots` | integer | range `0` to `15` | Number of dots required before c-ares tries a name as absolute. |
| `udp-port` | integer | range `1` to `65535` | UDP DNS server port. |
| `tcp-port` | integer | range `1` to `65535` | TCP DNS server port. |
| `socket-send-buffer-size` | integer | greater than `0` | DNS socket send buffer size. |
| `socket-receive-buffer-size` | integer | greater than `0` | DNS socket receive buffer size. |
| `edns-packet-size` | integer | range `1` to `65535` | EDNS packet size. |
| `udp-max-queries` | integer | greater than or equal to `0` | Maximum number of UDP queries allowed by c-ares. |
| `rotate` | boolean | boolean | Enables or disables c-ares server rotation. |

#### Search and Source Options

| Option | Type | Validation | Description |
| --- | --- | --- | --- |
| `domains` | array of strings | non-empty array, non-empty strings | Search domains passed to c-ares. |
| `lookups` | string | contains only `b` and `f`; no repeated characters | Lookup source order. `b` means DNS, `f` means hosts file. |
| `resolvconf-path` | string | non-empty | Custom resolv.conf path. |
| `hosts-path` | string | non-empty | Custom hosts file path. |
| `sortlist` | string | non-empty | c-ares sortlist string. |
| `servers` | string or array of strings | non-empty; array items may not contain commas | DNS servers passed to c-ares. A string may use c-ares CSV syntax; an array is joined as CSV. |

Example:

```json
{
  "dns": {
    "servers": ["1.1.1.1", "8.8.8.8"],
    "lookups": "bf",
    "domains": ["example.com"],
    "hosts-path": "/etc/hosts"
  }
}
```

`lookups` examples:

| Value | Meaning |
| --- | --- |
| `"b"` | DNS only. |
| `"f"` | Hosts file only. |
| `"bf"` | Try DNS, then hosts file. |
| `"fb"` | Try hosts file, then DNS. |

#### `dns.flags`

When `flags` is omitted, WaterWall enables `["edns", "stayopen"]`. `stayopen`
keeps idle UDP and TCP DNS connections available for later queries. This applies
to native DNS sockets and to the DNS lines used by `direct` and `chain` providers.
Errors, downstream closure, server or connection rotation, and shutdown can
still close a connection; a later query opens another when needed.

An explicit `flags` value replaces the entire default set; it does not add to it.
For example, `"flags": ["edns"]` keeps EDNS but disables idle connection reuse,
and `"flags": 0` disables all flags. To add a flag while preserving the defaults,
include both `edns` and `stayopen` in the explicit value.

`flags` configures supported c-ares flags. It can be written as:

1. A numeric bitmask.
2. A single flag name.
3. An array of flag names.
4. An object whose keys are flag names and whose values are booleans.

Examples:

```json
{
  "dns": {
    "flags": ["edns", "stayopen", "dns0x20"]
  }
}
```

```json
{
  "dns": {
    "flags": {
      "edns": true,
      "stayopen": true,
      "dns0x20": true,
      "use-vc": false
    }
  }
}
```

Supported flag names:

| Name | c-ares flag |
| --- | --- |
| `"usevc"` | `ARES_FLAG_USEVC` |
| `"use-vc"` | `ARES_FLAG_USEVC` |
| `"tcp"` | `ARES_FLAG_USEVC` |
| `"primary"` | `ARES_FLAG_PRIMARY` |
| `"igntc"` | `ARES_FLAG_IGNTC` |
| `"ignore-truncated"` | `ARES_FLAG_IGNTC` |
| `"norecurse"` | `ARES_FLAG_NORECURSE` |
| `"no-recurse"` | `ARES_FLAG_NORECURSE` |
| `"stayopen"` | `ARES_FLAG_STAYOPEN` |
| `"stay-open"` | `ARES_FLAG_STAYOPEN` |
| `"no-search"` | `ARES_FLAG_NOSEARCH` |
| `"no-aliases"` | `ARES_FLAG_NOALIASES` |
| `"nocheckresp"` | `ARES_FLAG_NOCHECKRESP` |
| `"no-check-response"` | `ARES_FLAG_NOCHECKRESP` |
| `"edns"` | `ARES_FLAG_EDNS` |
| `"no-default-server"` | `ARES_FLAG_NO_DFLT_SVR` |
| `"no-dflt-svr"` | `ARES_FLAG_NO_DFLT_SVR` |
| `"dns0x20"` | `ARES_FLAG_DNS0x20` |

When object syntax is used, `true` enables a flag and `false` leaves it disabled.

#### `dns.server-failover`

`server-failover` is an object passed to c-ares server failover options.

| Option | Type | Default | Validation | Description |
| --- | --- | --- | --- | --- |
| `retry-chance` | integer | `10` | range `0` to `65535` | c-ares retry chance value. |
| `retry-delay-ms` | integer | `5000` | greater than or equal to `0` | Delay before retrying a failed DNS server. |

Example:

```json
{
  "dns": {
    "server-failover": {
      "retry-chance": 25,
      "retry-delay-ms": 2000
    }
  }
}
```

## Advanced examples

### Structural Example

```json
{
  "log": {
    "path": "log/",
    "internal": {
      "loglevel": "INFO",
      "file": "internal.log",
      "console": true
    },
    "core": {
      "loglevel": "INFO",
      "file": "core.log",
      "console": true
    },
    "network": {
      "loglevel": "INFO",
      "file": "network.log",
      "console": true
    },
    "dns": {
      "loglevel": "INFO",
      "file": "dns.log",
      "console": true
    }
  },
  "misc": {
    "workers": 4,
    "ram-profile": "server",
    "mtu": 1500,
    "try-enabling-bbr": true,
    "libs-path": "libs/"
  },
  "dns": {
    "domain-strategy": "prefer-ipv4",
    "timeout-ms": 1000,
    "max-timeout-ms": 5000,
    "tries": 5,
    "query-cache-max-ttl": 1800,
    "ndots": 1,
    "udp-port": 53,
    "tcp-port": 53,
    "socket-send-buffer-size": 262144,
    "socket-receive-buffer-size": 262144,
    "edns-packet-size": 1232,
    "udp-max-queries": 0,
    "flags": ["edns", "stayopen", "dns0x20"],
    "rotate": true,
    "domains": ["example.com"],
    "lookups": "bf",
    "resolvconf-path": "/etc/resolv.conf",
    "hosts-path": "/etc/hosts",
    "sortlist": "10.0.0.0/8",
    "servers": ["1.1.1.1", "8.8.8.8"],
    "server-failover": {
      "retry-chance": 10,
      "retry-delay-ms": 5000
    }
  },
  "configs": [
    "config.json"
  ]
}
```

All top-level sections except `configs` are optional, but production configs
should usually keep `misc` explicit so the worker count, MTU, library path, and
memory profile are intentional.

### DNS-Tuned `core.json`

```json
{
  "log": {
    "path": "log/",
    "core": {
      "loglevel": "INFO",
      "file": "core.log",
      "console": true
    },
    "network": {
      "loglevel": "WARN",
      "file": "network.log",
      "console": false
    },
    "dns": {
      "loglevel": "DEBUG",
      "file": "dns.log",
      "console": true
    },
    "internal": {
      "loglevel": "INFO",
      "file": "internal.log",
      "console": false
    }
  },
  "misc": {
    "workers": 8,
    "ram-profile": "client-larger",
    "mtu": 1500,
    "try-enabling-bbr": true,
    "libs-path": "libs/"
  },
  "dns": {
    "domain-strategy": "prefer-ipv4",
    "servers": [
      "1.1.1.1",
      "8.8.8.8"
    ],
    "timeout-ms": 1000,
    "max-timeout-ms": 5000,
    "tries": 5,
    "query-cache-max-ttl": 600,
    "lookups": "bf",
    "flags": [
      "edns",
      "dns0x20"
    ],
    "rotate": true,
    "server-failover": {
      "retry-chance": 10,
      "retry-delay-ms": 5000
    }
  },
  "configs": [
    "server.json",
    "reverse.json"
  ]
}
```
