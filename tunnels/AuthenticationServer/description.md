<!--
Documentation version: 168
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/AuthenticationServer.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/AuthenticationServer.mdx, and all files must keep the same documentation version.
-->

# AuthenticationServer Node

## Overview

`AuthenticationServer` is a logical chain-end node for user database management.

It owns the local account store, accepts framed requests and pushes policy
changes on authenticated connections. Transport nodes own the sockets.
Administrative changes and accepted producer usage survive ordinary restarts.

### What It Does

- acts as the upstream end of a logical request/response chain
- loads the `db-path` checkpoint and replays its journal under an exclusive lock
- restores a missing or malformed primary only from a fully valid recovery backup
- privately preserves malformed primary bytes before atomic restoration, retaining the recovery backup
- periodically checkpoints all accounts, store revisions and producer identities
- publishes the previous committed primary as recovery backup before atomically replacing the primary
- can write hourly, daily, or weekly normal backup snapshots for operator use
- buffers upstream bytes until a full outer request message is available
- supports multiple request frames inside one outer message
- dispatches request frames to internal modules by request type
- sends one downstream response message containing all response frames for the processed request message

Available modules are `Authenticate`, `ping`, `GetUserBySHA256Hex`, `GetUserBySHA256Base64`, `GetUserBySHA256`,
`GetUserBySHA224Hex`, `GetUserBySHA224Base64`, `GetUserBySHA224`, `GetUserByPassword`, `AddNewUser`, `UpdateUser`,
`GetUsersPage`, `PushUserStats`, `Live` and `Installed`.

The node selects TCP from the destination transport offer during `Init`.
It closes lines whose offers do not include TCP.

## Typical placement

`AuthenticationServer` is the last node in a logical authentication chain.

A typical authentication chain is:

```text
AuthenticationClient -> AuthenticationServer
```

It must not have a `next` node.

## Minimal practical example

Node fragment; define the referenced neighbors and peers in the same deployment.

Prepare `users.json` in the documented database format and replace `long-random-secret` with the matching AuthenticationClient secret. A listener/transport must feed the framed control connection into this terminal node. `auth-clients` credentials authenticate control clients, not end users.

The control protocol carries credentials and user passwords. Untrusted remote links require an authenticated encrypted transport with server identity verification; the direct in-process or loopback examples do not provide that protection.

```json
{
  "name": "auth-db",
  "type": "AuthenticationServer",
  "settings": {
    "db-path": "users.json",
    "file-save-rate-ms": 10000,
    "auth-clients": [
      {
        "name": "edge-1",
        "secret": "long-random-secret",
        "allow-stats-push": true,
        "allow-user-pull": true,
        "allow-user-write": false,
        "session-idle-timeout-ms": 600000
      }
    ]
  }
}
```

See [Configuration](#configuration) for defaults and conditional requirements and [Usage and troubleshooting](#usage-and-troubleshooting) for complete examples and operational limits.

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node.

- `type` `(string)`
  Must be exactly `"AuthenticationServer"`.

#### `settings`

- `db-path` `(string)`
  Path to an existing users JSON database file. For first start, create it with `{"users":[]}`; an absent or empty file does not create a new database automatically. The primary and `.backup` must be regular files, not symbolic links (or Windows reparse points).

- `file-save-rate-ms` `(positive integer)`
  Periodic checkpoint interval in milliseconds. Journal commits have their own flush boundary.

- `compression` (optional string, default `"brotli"`)
  Set `"none"` on either peer to disable producer compression in both directions.
  Each connection negotiates the [frame format](#producer-compression) independently.

- `compression-min-bytes` (optional integer, default `1024`)
  The smallest uncompressed frame body in bytes this server will try to compress.
  Use a plain JSON integer from `0` through `1048576`. Zero removes the sender's
  size threshold. Bodies over 1 MiB always travel raw. Both settings must be unique.

- `session-idle-timeout-ms` `(optional positive integer, default: 600000)`
  Default session inactivity timeout in milliseconds. `600000` is 10 minutes.

- `live-interval-ms` (optional integer, default `500`)
  Shared [measurement interval](#live-module) in milliseconds. Use one plain JSON
  integer from `50` through `60000`. Zero and duplicate keys fail startup.
  To disable live measurements, set `live-disabled` on each reporting producer.

- `policy-history-entries` (optional integer, default `100000`)
  Keep 1 to 100,000 ordered account changes per server, subject to a shared
  64 MiB record budget. When a producer falls behind either limit it must
  receive a new image. This history lives only for the current server run.

- `snapshot-max-bytes` `(optional positive integer, default: 268435456)`
  Aggregate producer snapshot allowance in bytes, including encoded records, row offsets, snapshot metadata and temporary row-construction storage. Sessions acquiring identical configuration/statistics revisions share storage. A new capture that does not fit returns `snapshot-resource-limit`; existing captures remain intact.

- `snapshot-idle-timeout-ms` `(optional positive integer, default: 60000)`
  Idle lease for a producer traversal. Every successful page renews it. Terminal validation, a replacement traversal, session replacement/expiry and shutdown release references; idle leases are also reclaimed before page acquisition and by the session sweep. Every image also has a 120-second transfer deadline.

- `verbose` `(optional boolean, default: false)`
  Enables focused debug logs for line lifecycle, module dispatch, permission refusals and response queue/send flow.
  It does not log secrets, session tokens, passwords or raw user JSON.

- `normal-backups` `(optional string: "hourly", "daily", or "weekly")`
  Enables write-only normal backup snapshots. This field must be specified together with `normal-backups-path`; specifying
  only one of the pair is rejected.

- `normal-backups-path` `(optional string)`
  Directory used for normal backup snapshots. Relative and absolute paths are accepted. The directory is created with
  `createDirIfNotExists()` when it does not already exist. This field must be specified together with `normal-backups`.

- `normal-backups-count-limit` `(optional positive integer, default: 10)`
  Maximum number of normal backup snapshot files to keep for the configured database and period mode. This field is only
  accepted when normal backups are enabled.

- `auth-clients` `(non-empty array)`
  AuthenticationClient credentials and permissions. Each entry must contain non-empty `name` and `secret` strings.
  `allow-stats-push`, `allow-user-pull`, and `allow-user-write` are optional booleans and default to `false`.
  `session-idle-timeout-ms` is optional per client and defaults to the top-level session timeout.
  `live-disabled` is an optional unique Boolean, default `false`. A producer
  with `allow-stats-push` contributes to expected coverage unless explicitly
  disabled here. Turning off samples at the client alone leaves a missing
  location. Disabling samples preserves permission to submit usage.
  Both peers reject credentials at startup unless the exact escaped JSON handshake, including a 64-byte resume epoch,
  fits 16,375 bytes. Credentials are never truncated.

`file-save-rate-ms`, both the server-wide and per-client `session-idle-timeout-ms`, and
`normal-backups-count-limit` and `snapshot-idle-timeout-ms` accept plain JSON integers from `1` through `2147483647` (`INT_MAX`).
`file-save-rate-ms` is required. Optional defaults or the per-client inherited timeout apply only when the setting
is absent. Present zero, negative, fractional, decimal/exponent, string, `null`, or out-of-range values fail startup
before timers or backup retention use the value. `snapshot-max-bytes` uses the same exact-integer rules, with a maximum of the smaller of `SIZE_MAX` and `INT64_MAX`.

`verbose` and each producer's `allow-stats-push`, `allow-user-pull` and `allow-user-write`
accept only JSON Booleans and default to `false` when absent. Other types (including `null`,
strings and numbers) and duplicate occurrences of these fields in the same object fail startup.
Diagnostics identify the field and, for a producer permission, its array index.

### Administrative Audit Log

Omitting `audit-log` disables this feature. To enable it, add this object inside
`settings`:

```json
{
  "audit-log": {
    "path": "logs/auth-admin.jsonl",
    "max-file-size": 16777216,
    "max-files": 7
  }
}
```

`path` is required and names the active file exactly; relative paths use the
process working directory. Create its parent directory before starting WaterWall.
`max-file-size` is an integer byte limit, default 16777216 (16 MiB), from 16384
through 1073741824. `max-files` defaults to 7 and accepts 2 through 32, including
the active file. Unknown keys, duplicate keys and incorrect types are rejected.
There is no severity/log-level setting: ordinary logger filtering does not filter
audit events.

Rotation happens before appending a complete record that would exceed the size
limit. Archives are `path.1` (newest) through `path.N-1`; the oldest is removed
when necessary. Existing complete files are appended, not truncated on startup.
A nonempty active file without a final newline is refused; inspect and repair it
before restarting. The active file, archives and persistent `path.lock` sidecar
belong to this one writer. Use a dedicated path in an operator-controlled directory.
The active file, archives and lock must all stay separate from the primary,
recovery copy, journal (`db-path.wal`), its lock (`db-path.wal.lock`) and ordinary logs. When normal backups are
enabled, an active audit filename matching `authenticationserver-*.json` is
reserved inside `normal-backups-path`; canonical directory aliases are also
rejected. A distinct filename such as `auth-admin.jsonl` may share that directory.
Do not remove the lock
sidecar or rename/rotate these files externally while the server runs. The writer
requires regular files without link aliases, applies private permissions and
excludes a second writer. On Unix files are owner-only (`0600`); Windows uses a
protected ACL for the process user and SYSTEM. Startup fails if enabled audit
logging cannot open or validate its files. Audit path validation preserves the
current `MAX_PATH` bound, including archive/lock suffixes and resolved parent
names; it reports unsupported lengths/basenames, failed parent resolution and
actual protected-file overlaps separately. A resolution failure refuses startup.

The node records commits and samples rejections for `create-user`, `update-user`,
`change-user-password`, `reset-user-traffic` and `delete-user` requests that
reach their registered handlers. It also
records the producer protocol's committed `AddNewUser` and `UpdateUser` outcomes and samples
rejections, including permission refusals from an authenticated producer. Reads, authentication,
traffic batches and gateway rejections before target dispatch do not create
administrative audit records. Unauthenticated producer refusals consume no queue slots or dropped-event counts.
This is an account-administration trail, not a
complete access/security log.

Each UTF-8 JSON line contains these bounded, permitted fields:

| Field | Meaning |
| --- | --- |
| `timestamp_ms` | UTC Unix wall-clock milliseconds as a decimal string; clock adjustments can move it backward. |
| `server_instance`, `sequence` | Process-local server identity and accepted-record order; sequence is a decimal string. Use these to distinguish restarts and ordering. |
| `config`, `node` | Logical target configuration and node names. |
| `source`, `actor` | `api` and authenticated API client name, or `producer` and authenticated producer name. A drain summary uses `server` with null actor. Unavailable identity is `null`. |
| `gateway_config`, `gateway_node` | Logical APIServer identity for API calls; `null` for producer calls. A client name alone need not be globally unique. |
| `operation`, `user_id` | Fixed operation name and canonical decimal account ID, or `null` when parsing did not establish an ID. |
| `outcome`, `error` | `committed` with `null` error, or `rejected` with a fixed error code. |
| `config_revision` | Exact committed configuration revision as a decimal string; `null` for rejection. |
| `fields` | Public configuration leaf names selected by an edit, without values. Creation and password operations use `account` or `credentials` markers or both. Deletion records `account`. Traffic resets record `stats.traffic`. Same-value edits can still name their selected fields. |
| `node_suppressed_rejections` | Optional exact decimal-string count of intentionally omitted rejections across this server, not the sampled actor/error. |
| `identity_truncated` | Whether an actor/gateway label exceeded the bounded copied identity. Configured target/producer labels are validated when auditing is enabled. |

Both sources use public field spelling such as `enabled`, `notes`,
`limit.traffic.u`, `wireguard_allowed_ips` and `time.expire_at_ms`. No password,
derived credential, producer secret, token, request body or edited field value
is included. A successful event is queued at the actual revision commit, before
reply delivery. Losing a reply does not change that event into a rejection.
Producer `AddNewUser` retains its existing save-and-rollback behavior: a failed
save followed by rollback is rejected, not committed. The server reclaims only this unpublished last addition's
storage slot while continuously holding its exclusive transaction lock; retries reuse retained capacity.
Ordinary removal still retains stable slots and invalidates the removed pointer.

A fixed 256-record queue separates account operations from file output. Its short
mutex protects bounded metadata copies only; JSON rendering, disk I/O, rotation
and diagnostics run on one background writer. Queue-full or file failures never
roll back account changes or turn a committed acknowledgement into failure.
A full queue drops a committed event and records degraded health. A file I/O failure
faults the writer for this instance: uncertain/partial bytes are never followed by
later records; queued and subsequent events are counted as dropped. Fix the
underlying issue and restart to resume file output. Normal shutdown drains
accepted records before freeing the writer; a previously faulted writer cannot
recover missing records.

Rejected operations are sampled at most once per five monotonic seconds per server instance, across API and
producer callers, and only while FIFO occupancy is below 16 of 256 slots. Idle time does not accumulate a burst;
committed records retain normal admission to every free slot. Intentional omissions increment the saturating
`suppressed_rejections` counter without degrading health. The next admitted rejection carries their node-wide
`node_suppressed_rejections` count, independent of that sample's identity/error. Orderly drain may append one
`source: "server"`, `operation: "rejection-summary"`, `outcome: "rejected"`, `error: "suppressed-rejections"` record
with null actor/gateway/user/revision and empty fields. Writer failure is checked before sampling: real record loss
still increments `dropped_records` and latches unhealthy status. Routine malformed Ping/AddNewUser diagnostics use
verbose debug logging; protocol refusals and real save/file/resource warnings remain.

`status.audit` is always present. It contains `enabled`, `healthy`,
`queued_records`, `written_records`, `dropped_records`, `suppressed_rejections`, `write_failures` and
`last_error`. Counters are unsigned decimal strings and reset when this node is
created. `queued_records` excludes the record currently being written;
`written_records` counts successful append-and-flush operations. Independently
sampled counters describe current activity rather than a transactionally frozen
accounting equation. `healthy` stays false after a lost record or I/O failure.
`last_error` is `null` or a fixed code: `queue_full`, `sequence_exhausted`, `open`,
`write`, `flush`, `rotate`, `close`, or `invalid-file`. Status never exposes file
paths, native error text or record contents. Disabled logging reports healthy,
zero counters and a null error. The ordinary diagnostic logger also reports
startup/runtime audit errors.

Queued is not written, and flushed is not crash-durable. The audit file is not
atomically committed with the users database, has no per-record disk-sync
promise, no replay/recovery protocol and no tamper-evidence guarantee. Account
API success confirms a [store commit](#save-behavior). Audit events alone
cannot establish that an edit committed or reached all connected locations.

### Database Format

The database is parsed and exported through the existing Waterwall user helpers:

- `ww/objects/users.h`
- `ww/objects/user.h`

The recommended initial import has a `users` array. The managed store adds
[checkpoint metadata](#save-behavior) when saving it.

```json
{
  "users": [
    {
      "id": 1001,
      "name": "alice",
      "password": "alice:alice-secret",
      "email": "alice@example.com",
      "wireguard-allowed-ips": "10.44.0.23/32",
      "enabled": true,
      "limit": {
        "traffic": {
          "up": 1073741824,
          "down": 1073741824,
          "total": 2147483648
        },
        "bandwidth": {
          "up": 1048576,
          "down": 1048576
        },
        "ips": 4,
        "devices": 2,
        "connections-in": 16,
        "connections-out": 16
      },
      "time": {
        "created-at-ms": 1735689600000,
        "expire-at-ms": 1767225600000
      },
      "stats": {
        "traffic": {
          "up": 0,
          "down": 0
        },
        "connections-in": 0,
        "connections-out": 0
      }
    }
  ]
}
```

Saved databases are written as an object containing a `users` array.

Normal backup files are not used for startup recovery. They are historical snapshots written for the program user only;
the server still restores only from the existing `db-path.backup` recovery file.

#### Accepted User Database Layouts

`usersFeedJson()` accepts these input layouts:

- `null`, an empty array, or an empty object
- an array of user objects: `[user, ...]`
- an object with a `users` array: `{"users": [user, ...]}`
- an object map: `{"alice": user, "bob": user}`
- one standalone user object containing `id` or `user-id`, plus `password` or `pass`

For object maps, the object key is used as a username hint only when the user object itself has no non-empty `name`.
A string-valued `password` or `pass` selects a standalone record; object-valued
entries named `password` or `pass` remain ordinary map entries. An existing
`password` field takes precedence over fallback `pass` during credential
validation, even if the selected field is malformed. A `users` wrapper takes
precedence over the other layouts. Import reserves at most 64 speculative records
above the existing count, then grows storage as entries validate. Failed append
restores existing records and indexes; allocated capacity may remain.
The saver always rewrites the database in the normalized `{"users": [...]}` form.

Before importing any layout, the file reader keeps the exact byte count and validates
the complete JSON document. One leading UTF-8 BOM is accepted for database files only. Trailing non-whitespace bytes, concatenated documents,
raw or decoded NUL, invalid UTF-8 and duplicate decoded object keys reject the file.
Ordinary trailing JSON whitespace is allowed. An invalid primary follows the normal
backup-recovery path. These checks retain the existing cJSON nesting limit and do
not impose API-envelope byte or value-count limits on database files. Rejection logs contain a static reason and byte offset, never source text; tree-wide duplicate-key/number-range checks report the document-end offset. Account refusals identify the zero-based entry and durable ID when available. A normal load and a restore both log the loaded user count.

In this example, `password` is still the authentication lookup key. The `id` is a separate durable user identity: keep it
unique and stable for that user so Waterwall can do safe, fast lookups and carry local runtime state across user-table
refreshes.

#### User JSON Structure

A user object must contain a unique non-zero `id` and a password string. All other fields are optional:

- `id` or `user-id` `(required unsigned integer)`
  Durable logical user identity. Keep it unique across the users database and stable for the lifetime of that logical
  user. The password is still the authentication lookup key; `id` exists so Waterwall can resolve users safely and
  quickly across table refreshes, usage accounting, and runtime limit checks.

- `membership` (server-assigned unsigned integer)
  The server includes this generation in stored records and producer images.
  The pair of `id` and `membership` identifies one continuous account in a store.
  Creating a replacement account with the same ID assigns a fresh generation.
  Omit this field when preparing initial account data.

- `password` or `pass` `(required string)`
  Plaintext password used to create the user's password hash lookup keys.
  When a traffic-serving node such as `Socks5Server` authenticates a separate username and password pair, store the
  combined lookup string here. `Socks5Server` uses the literal form `username:password`, for example
  `"alice:alice-secret"`.

- `name` `(optional string)`
  Human-readable username. User names must be unique when non-empty.
  It is metadata for operators and is not used by forexample `Socks5Server` when checking SOCKS username/password credentials.

- `email` `(optional string)`
  User email metadata.

- `notes` `(optional string)`
  Free-form operator notes.

- `gid` or `group-id` `(optional unsigned integer)`
  Group identifier.

- `enabled` or `enable` `(optional boolean)`
  Defaults to `true`. Set to `false` to disable the user.

- `record-stat-interval-ms` `(optional non-negative integer)`
  Statistics record interval. If omitted, the default from `user.h` is used.

- `wireguard-allowed-ips` `(optional string)`
  One normalized WireGuard inner CIDR owned by this user, for example `"10.44.0.23/32"` or `"fd00::23/128"`.
  Empty, `null`, or omitted means the user has no WireGuard allowed IP configured. The field accepts IPv4 and IPv6, but
  it must contain exactly one CIDR, not a comma-separated list. Addresses require complete strict dotted-decimal IPv4
  or IPv6 syntax, including valid embedded IPv4 forms. Shorthand/octal/hex IPv4, oversized IPv6 groups and trailing
  garbage are rejected. Surrounding whitespace is trimmed; internal whitespace is invalid. Saved JSON normalizes the network address, so
  `"10.44.0.23/24"` is written back as `"10.44.0.0/24"`. Two users must not have overlapping WireGuard allowed ranges.

- `limit` `(optional object)`
  User limits. Missing fields mean no limit.

- `time` `(optional object)`
  User time metadata.

- `stats` `(optional object)`
  Runtime statistics. This is usually maintained by Waterwall, but can be supplied or updated when needed.

The numeric fields accept JSON numbers when they fit in JSON's safe integer range. Larger values may be written and
read as decimal strings.

#### `limit` Object

`limit` can contain:

- `traffic`
  Object with `up`, `down`, and `total` byte limits. `u`/`d` are also accepted for `up`/`down`.

- `bandwidth`
  Object with `up` and `down` byte-per-second limits. `u`/`d` are also accepted.

- `ips` or `ip`
  Maximum IP count.

- `devices`
  Maximum device count.

- `connections-in` or `cons-in`
  Maximum inbound connection count.

- `connections-out` or `cons-out`
  Maximum outbound connection count.

Zero or missing limit values mean unlimited.

#### `time` Object

`time` can contain:

- `created-at-ms` or `created_at_ms`
- `first-usage-at-ms` or `first_usage_at_ms`
- `expire-at-ms` or `expires-at-ms`
- `expire-after-first-usage-ms` or `expire-after-first-use-ms`

The same time fields are also accepted at the top level of the user object. Values are milliseconds since Unix epoch,
except `expire-after-first-usage-ms`, which is a duration after first usage.
Omitting `created-at-ms` on import uses the current wall time. An explicit `0` survives database saves, reloads
and synchronization with clients.

#### `stats` Object

`stats` can contain:

- `ips` or `ip`
- `devices`
- `connections-in` or `cons-in`
- `connections-out` or `cons-out`
- `speed` (import-only statistics; the current normalized serializer omits it)
  Object with `up`/`down` or `u`/`d`.
- `traffic`
  Object with `up`/`down` or `u`/`d`.

#### User Database Concerns

- Passwords are stored in the JSON database as plaintext because `userToJson()` exports the `password` field. Protect
  `db-path`, `db-path.wal` and all backup files with permissions appropriate for secret material.
- For `Socks5Server`, the stored password is the final authentication lookup key in `username:password` form, not just the
  password part submitted by the SOCKS client.
- Password-derived lookup keys are not stored directly in JSON. They are rebuilt from `password` while loading users.
- The SHA-256 password hash is the canonical password lookup key. SHA-224 is also indexed for explicit SHA-224 lookups.
  UUID credentials and WireGuard-style public keys are derived from the same password when applicable. Two users must not
  share the same password/SHA-224, SHA-256, UUID credential, or derived WireGuard public key.
- `wireguard-allowed-ips` is durable user configuration, not a password-derived key. It is stored in JSON, synchronized
  by `GetUsersPage`, and validated so configured ranges do not overlap between users.
- `id` is stable for the lifetime of the account. Recreation assigns a fresh
  `membership`. Traffic and reservations from a previous owner stay separate.
- Keep producer names stable. The store records names, epochs, sequence
  numbers and digests. Secrets stay in `settings.auth-clients`.
- The authoritative in-memory table tracks separate configuration and statistics revisions. These revisions are server
  metadata, not fields inside individual user objects.
- `AddNewUser` rejects duplicate usernames, duplicate durable user ids, duplicate password-derived lookup keys, and
  overlapping `wireguard-allowed-ips`, then checkpoints the account and its new configuration revision together.
- `UpdateUser` selects an existing account by durable `id` and patches only explicitly supplied configuration leaves.
  It preserves usage, creation/first-use timestamps, credentials and live reservations. Each accepted nonempty patch
  advances the configuration revision once, including a same-value assignment, and journals the new record.
- `PushUserStats` is the only remote usage-reporting operation. It accepts deduplicated traffic-byte deltas and advances
  the statistics revision when a new batch is accepted. Configuration-write and statistics-push permissions are separate.
- Startup loading validates lookup-table consistency. A corrupted primary file can be recovered from `db-path.backup`,
  but an invalid backup cannot be repaired automatically.
- Use the [maintenance tool](#offline-maintenance) for stopped edits. Manual changes can invalidate
  the checkpoint or discard accepted traffic.

#### Synchronizable account admission

Every account accepted by startup import, producer creation/configuration updates or administrative
create/update/password transactions must fit one complete synchronization page. The bound subtracts the nine-byte
response frame header and actual worst-case page metadata from the 16 MiB response payload. Each row reserves all
possibly exported scalar fields at maximum serialized width, including currently omitted zero statistics and future
traffic/first-use/time growth. It does not cap the aggregate table or shrink valid six-MiB rows.

Five owned variable strings (name, password, email, notes and normalized Allowed IPs) retain derived JSON-escaped byte
charges and encoding state. Preparation computes replacement charges; transactions overlay only selected fields under
the configuration lock, without scanning unchanged large strings or taking statistics locks. String and metadata ownership
move together through copies, imports, setters and prepared commits. Generic objects may retain unexportable text; the
server imposes this policy. Exact bounded read serialization remains a defensive check.

Refusals use producer `user-too-large` and administrative `user_too_large`, before insertion, precommit ACK, revision,
index or revision changes. The store may checkpoint prior committed work before
a mutation attempt. The same rule rejects valid oversized imports at startup without backup fallback.
This admission bound is separate from administrative request/working-memory and index-growth limits. At current default
create allowance, index growth can refuse around 26,214 users. On the current 64-byte Allowed-IP tree-node layout,
growing a full 8,192-capacity tree to 16,384 charges 1,048,640 bytes, exceeding a bounded configuration patch's 1 MiB
growth allowance. Existing reserved capacity or other insertion paths can support more ranges: this is a growth
boundary, not a table-size cap. These practical sizes depend on build/value geometry, not a guaranteed user-count
limit or a new memory budget. Increase APIServer `handler_working_memory` when the create transaction needs more index-growth allowance; the bounded Allowed-IP update allowance remains 1 MiB. These request limits are independent of the producer snapshot allowance.

## Usage and troubleshooting

### Configuration Example

```json
{
  "name": "auth-db",
  "type": "AuthenticationServer",
    "settings": {
      "db-path": "users.json",
      "file-save-rate-ms": 10000,
      "normal-backups": "daily",
      "normal-backups-path": "backups/",
      "normal-backups-count-limit": 10,
      "session-idle-timeout-ms": 600000,
      "verbose": false,
      "auth-clients": [
        {
          "name": "edge-1",
          "secret": "long-random-secret",
          "allow-stats-push": true,
          "allow-user-pull": true,
          "allow-user-write": false,
          "session-idle-timeout-ms": 600000
        }
      ]
    }
}
```

### Save Behavior

The store owns `db-path`, its private write-ahead journal `db-path.wal`, the
exclusive lock `db-path.wal.lock` and the previous checkpoint `db-path.backup`.
Use a dedicated local directory. Keep the primary and journal together.
The lock file can remain after the process exits.

On first use an imported table receives a store lineage. The first write
checkpoints it before accepting a journal suffix. A managed checkpoint has
`users`, `waterwall-store` metadata and an integrity checksum `sha256`. Metadata
includes store, configuration and statistics revisions plus producer
checkpoints. The server validates a complete usage batch, flushes it with the
producer checkpoint and only then acknowledges it. Replaying a confirmed
batch preserves a later reset. A new enrollment, account edit or usage
commit advances the store revision. Ordinary usage leaves edit tokens valid.
Live measurements, active sessions and local reservations stay out of the store.

A failed journal commit refuses the operation. If the server cannot establish
a definite rollback it stops immediately and requires recovery. File operations
are synchronous. A slow disk can delay reporting or cause a caller timeout.
The server also checkpoints before a write once the journal reaches 128 MiB.
A journal record is limited to 64 MiB and the file to 256 MiB.
A management mutation returning `storage_unavailable` left the proposed
change uncommitted. A late timeout or dropped reply is still uncertain.

The server captures the proposed database under the state write lock.
While the writer owns the immutable bytes it releases the state lock for
ordinary checkpoint I/O. It stages the proposed database in the primary
directory, publishes the previous primary as `db-path.backup`, then atomically
replaces `db-path`. A pending producer addition keeps the state lock through
the write so readers cannot observe an account that later rolls back.
If opening the previous primary confirms that it is absent, saving publishes the
current valid in-memory table directly and leaves any existing recovery backup
untouched; no recovery backup is required. The next ordinary save resumes rotation.
An empty file or an open/read/close failure is not treated as absence.
Primary replacement is the commit point. Failure before it rejects `AddNewUser` and rolls its in-memory addition back;
the recovery backup never receives that rejected proposal. History/pruning or directory-sync failures after replacement
are logged and do not turn a committed addition into a rejected operation.

All primary, recovery, history and staging outputs are private before their first secret byte: exclusive `0600`
creation on POSIX and a protected Windows DACL granting the process user and SYSTEM access. Startup restricts existing
primary and recovery files; a missing backup is allowed. An existing backup must have its permissions restricted even
when the primary is valid, without reading or parsing the backup contents. Thus an empty or malformed backup does not
prevent loading a valid primary, but a permission-restriction failure stops startup without replacing either file.
Running as root is supported: existing files need not be owned by the process user, and permission restriction changes
neither file ownership nor process privileges. Normal filesystem access and write errors still apply. Writes, flush,
file sync and close are checked. Staging names are unique and are never startup recovery candidates. Cleanup removes
only this operation's staging files. Normal process shutdown saves a loaded database. Startup rollback
releases resources without a final save, preserving the primary and recovery bytes
when later construction fails. Weekly history slots use the local Monday-based
calendar, including weeks containing daylight-saving transitions or a year boundary.
This is not a guarantee of recovery from arbitrary filesystem or power-loss failures.

Clean periodic ticks skip serialization and staging only after one successful process-local primary checkpoint,
when no in-memory mutation is dirty, the primary opens as a nonempty regular file without following links, and no
history slot is due. The first periodic save, explicit forced saves, producer `AddNewUser` and normal final shutdown
still save. A successful producer creation checkpoints the candidate and
earlier dirty changes with the resulting revisions. Failure restores prior
dirty state. Fresh enrollments and configuration or statistics commits mark
the checkpoint dirty. Exact usage replay leaves it unchanged. Primary success
clears dirty even when optional history output fails. The history
slot remains due, with failed optional writes retried no more than once per minute. During that backoff, otherwise clean periodic ticks skip full saves. A successfully written history snapshot records its slot even if pruning fails; pruning retries with the next period snapshot. Missing-primary repair and backup protection remain unchanged.

Skipped ticks leave `.backup` and primary-save result/age telemetry unchanged. `database_dirty` and
`primary_checkpoint_valid` are process-local status facts. File open/type/empty/access/close failures are failures,
not successful skips. The health probe does not hash or validate externally edited JSON; editing a live database file
is not an account-update API. Saving runs synchronously on the calling thread.

For a damaged audit tail, stop every writer, preserve/quarantine the evidence privately, and deliberately repair or
select a valid audit file before restarting. For abandoned stage files, first stop all writers and remove only positively
identified stale private staging files. Never use broad wildcard deletion while a writer might be active. Stage files
contain plaintext credentials and are not startup recovery candidates.

The server securely wipes its owned producer secrets, decoded Authenticate fields and temporary password lookup copies
before release. Snapshot capture clears temporary credential-bearing JSON trees, and the encoded snapshot rows are securely wiped when their last session reference is released. APIServer and
the dispatcher separately clear their owned secret copies at final release. Configuration trees, parser-internal
partial trees, transferred transport/handler buffers and OS copies remain outside these guarantees; neither files
nor all process copies are erased.

### Startup Recovery

The server replays complete journal records after the primary checkpoint.
An interrupted final append can leave a short tail. A corrupt complete record,
mismatched lineage, missing journal for a managed checkpoint or invalid
checksum stops startup. Preserve the files for diagnosis. A nonempty journal
prevents automatic recovery against a missing or malformed primary.

With no journal suffix, a missing primary can recover from a fully valid
`db-path.backup`. Malformed JSON, truncated/empty files and structurally invalid account data first require complete
backup validation, then exact original bytes are written to a unique private sibling `<db-path>.corrupt-<id>` with
exclusive no-clobber creation. The archive must flush and close successfully before atomic restoration; its path and
the recovery action are logged. Archive failure prevents replacement. Restoration failure retains the archive and
unchanged backup. Archives belong to the operator, are not recovery/pruning candidates and are never deleted automatically.

Read/open/close, permission, native-resource and candidate-construction failures stop startup without replacing either
file. A structurally valid but unsynchronizable record also stops startup, even with a usable backup: repair the account
identified by durable ID and the fixed size limit, without logging its text or credentials. Both database paths and
contents remain intact. An oversized backup cannot restore a missing or malformed primary. Historical snapshots are
never recovery candidates. Recovery from an older image starts a new lineage
and clears producer checkpoints. Preserve uncertain reports for reconciliation.
An older backup cannot identify which reports committed after it was written.

Retention considers only files with the exact database and mode prefix followed by a valid `YYYYMMDDHH.json`
for hourly snapshots or `YYYYMMDD.json` for daily and weekly snapshots. Weekly dates must be Mondays. Copies with
extra text such as `-copy.json` and corruption archives stay untouched. The newest successful write always survives,
even if the clock moves backward and the limit is one. Remaining slots keep the lexically latest period names.
A deletion failure leaves the primary save and history slot committed. The next snapshot retries pruning.

IPv4-mapped IPv6 Allowed-IP ranges retain the IPv6 family: `::ffff:10.0.0.1/128` is distinct from
IPv4 `10.0.0.1/32` for address lookup and overlap detection. Accepted CIDRs are not converted across families.

Native full JSON exports (`userToJson()`, `usersToJson()` and `usersUserToJson*()`) are trusted,
credential-bearing APIs. Callers own and must delete returned trees. Whole-table exports allocate and copy every
account under a collection read lock; public status callers should use the existing redacted projections.

### Offline maintenance

Use `WaterwallAccounts` from the **same build** as the server. Desktop builds
with AuthenticationServer include it beside `Waterwall`. Stop the server and
wait for it to exit. Each command takes the same exclusive store lock and
loads the complete store before serving a bounded read or edit.
Keep the primary and all sibling files together. Never edit a primary
or its recovery file by hand.

Send one UTF-8 JSON object on standard input, then close the input stream.
The executable accepts no arguments. Use a private pipe or restricted file for
passwords. The request limit is 64 KiB with four nested containers and 80
lexical values including keys. Paths are limited to 4,096 bytes and must also
fit the host's limits. Export checks the destination and recovery path under
the [audit path bounds](#administrative-audit-log) to prevent aliases. Each
request includes `db_path` and `operation`.
For example, on Linux a validation read for a stopped store looks like this.

```bash
printf '%s\n' '{"db_path":"users.json","operation":"validate"}' | build/linux/Release/WaterwallAccounts
```

| Operation | Additional request fields and result |
| --- | --- |
| `initialize` | Create an empty database at a fresh destination. |
| `import` | Read a [users JSON file](#database-format) named by `path` into a fresh destination. Keep the original until the new database and its export have been verified. |
| `validate` | Recover the committed state, verify account structure, credentials and indexes, and return metadata. Opening a store can perform [startup recovery](#startup-recovery). |
| `list-users` | Optional integer `limit` from 1 to 100, default 50, and optional `cursor`. Returns the same public `users` summaries as [list-users](#list-users) and a `next_cursor` string or terminal null. |
| `get-user` | Supply `id`. Returns the [public detail](#get-user) in `user` and the current `membership` generation. |
| `create-user` | Supply `id`, `if_match`, `password` and optional [config](#create-user). |
| `update-user` | Supply `id`, `if_match` and a nonempty [patch](#update-user). |
| `change-user-password` | Supply `id`, `if_match` and a new `password`. The two password operations accept nonempty strings of up to 32 KiB. |
| `reset-user-traffic` | Supply `id` and `if_match`. Clear accepted upload and download together, preserving first use and producer checkpoints. |
| `delete-user` | Supply `id` and `if_match`. Recreating that ID creates a different membership. |
| `export` | Write a complete backup to a new file named by `path`. Protect it like the database. It contains credentials and compatible producer checkpoints. |
| `restore` | Read a verified export named by `path` into a fresh destination. Reject incomplete or damaged bundles. |

A successful command exits zero and writes one JSON object of at most 256 KiB
plus a newline. All successes include `lineage`, `commit_revision`,
`config_revision`, `stats_revision`, `total_users` and an opaque `edit_token`.
Use canonical decimal strings for IDs and returned numbers. No password is
included in the reply. A large detail can return `record_too_large` while its
summary remains available.

Supply the last stopped-store `edit_token` as `if_match` on **every** edit,
including creation. The token binds the store lineage and commit revision.
An intervening commit invalidates the token and list cursor, including a
commit recorded only in the journal. Keep these values separate from the
running server's management API tokens. A refusal exits nonzero and returns
an error such as `{"error":{"code":"conflict"}}`. On `conflict`, reread and
reconsider the edit. On `stale_cursor`, restart the list. On `store_unavailable`,
check ownership, permissions and store health. On `import_required`, the file
has no persistent store identity. Use `import` to create a managed copy at a
fresh destination. A missing or truncated reply
leaves the outcome uncertain. Check the store before attempting another edit.

Restore into a different `db_path` and validate it before selecting it in the
server configuration. Restore creates a new lineage. Preserve the previous
store and pending location reports for reconciliation. A backup cannot prove
which reports were accepted after its creation, so the restored server cannot
acknowledge uncertain reports from the old lineage.

### Notes And Caveats

- The current authenticated outer message payload limit is 16 MiB; unauthenticated payload is limited to 16 KiB.
- The current request data limit is 16 MiB.
- The current response payload limit is 16 MiB.
- Queued and active responses share 16 MiB plus the 20-byte envelope in logical storage, and 32 MiB
  allocation charge per line. The aggregate response allocation limit across a server's lines
  is 256 MiB. Refusal closes only that line and releases its retained storage.
- Responses drain in FIFO order through at most 16 KiB stream chunks, preserving chain padding across
  worker turns. The server waits for a writable output and keeps active buffers charged until delivery.
- Temporary construction retains at most one bounded response frame, one growing message (each at most 16 MiB plus
  envelope), one bounded serialized JSON text (16 MiB plus five spare printer bytes), and one output chunk. Allocation
  replacement may briefly overlap old/new storage. Message construction grows capacity geometrically within the cap. JSON trees, account tables, pools and transport queues are separate;
  this budget is not a total-RSS bound.
- Complete request messages drain before checking incomplete-input limits; combined messages are not oversized frames.
  Incomplete input with a validated token stays below 16 MiB plus the 68-byte envelope, with at most
  32 MiB allocation charge after compaction. Unvalidated input retains at most 16 KiB plus 68 bytes and
  the greater of 128 KiB or one pool best-fit allocation for that maximum envelope. Apply the limit to each
  message separately. The current callback drains complete messages before the next delivery enters the parser. Empty deliveries are recycled.
  One extracted request and a compaction destination are bounded parsing scratch; the current synchronous delivery is
  outside the retained bound.
- Synchronization is paged: ordinary pages target 256 KiB/128 users and one exceptional record may use the hard
  response limit. The client defaults to 100,000 users and 256 MiB encoded user-record bytes per complete traversal;
  active/baseline/staged tables, indexes, parsing and runtime queues consume additional RAM. Account count is not a
  fixed users-per-16-MiB estimate.

- Each subscription token belongs to one line. Apply listener limits to bound connection count. All lines share a 256 MiB budget for response allocations.
- This node does not require left padding and does not prepend in-place.
- This node is not a packet tunnel and does not use packet-line semantics.

### Management API

The read-only operations are `status`, `get-user`, `get-user-with-password`,
`list-users` and `get-user-changes`. The server also registers `update-user`,
`create-user`, `change-user-password`, `reset-user-traffic` and
[`delete-user`](#delete-user) as writes for
[APIServer](../APIServer/description.md). Each operation takes an `application/json` body and
returns UTF-8 JSON. Configure an independent operator token and exact permissions
on the gateway. This entry permits redacted account reads and status.

```json
{"config":"central","node":"auth-db","operations":["status","get-user","list-users"]}
```

A `status` permission grants no account-read permission. `get-user` and
`list-users` apply to all accounts on the selected server. Cursors carry no
permission. Every continuation must authenticate and pass the gateway allowlist.
Read operations do not authenticate traffic users, change accounts, synchronize
clients or trigger a database save. Only `get-user-with-password` includes
the stored password in its response. Each privileged read or write requires
its own exact gateway permission.

All bodies are strict JSON objects: unknown/duplicate keys, malformed UTF-8, decoded
NUL, trailing input and incorrect types are rejected. Read bodies are limited to
4096 bytes, depth two and 16 lexical values; mutation bodies use the separate bounds
below. All numeric result leaves, including
IDs, revisions, counts, limits, bytes and times, are canonical unsigned decimal
**strings**; `enabled` remains a boolean. Account IDs in requests must also be
canonical decimal strings, from `"1"` through `"18446744073709551615"`, with no
sign or leading zero. This preserves IDs above JavaScript's exact integer range.

Successful status, detail and list reads include one top-level `edit_token`, sampled with the
configuration revision. It is an opaque 48-character lowercase hexadecimal value
binding the server instance to that revision, and is an optimistic edit
precondition rather than an authentication credential. A list page has one token
for the page. The existing 64-character pagination cursor remains separate.

#### `status`

Send `{}` for ordinary status. To include replication progress, send
`{"include_sync":true}`. The additional `sync` object gives `commit_revision`,
`policy_revision`, the earliest usable `resume_floor`, and counts of
`cold_images`, `history_gap_images`, `explicit_images` and `resumes`.
Cold starts include a new server run. Counts refer to successful stream starts.
The first 64 configured locations appear in order in `policy_lag`.
Each entry is the number of unconfirmed policy revisions as a decimal
string, or null until that location has subscribed and confirmed a position.

An ordinary status response looks like this.

```json
{
  "database_loaded": true,
  "database_dirty": false,
  "primary_checkpoint_valid": true,
  "user_count": "1200",
  "configured_producer_count": "4",
  "session_record_count": "5",
  "config_revision": "84",
  "edit_token": "000102030405060708090a0b0c0d0e0f0000000000000054",
  "stats_revision": "1902",
  "primary_save": {
    "last_result": "success",
    "last_attempt_age_ms": "3200",
    "last_success_age_ms": "3200"
  },
  "audit": {
    "enabled": false,
    "healthy": true,
    "queued_records": "0",
    "written_records": "0",
    "dropped_records": "0",
    "suppressed_rejections": "0",
    "write_failures": "0",
    "last_error": null
  }
}
```

`session_record_count` counts retained authentication sessions, not live control
connections, traffic connections, online users or devices. Save history is
process-local: `last_result` is `not_attempted`, `success` or `failure`. Before the
first runtime save both ages are `null`; loading/recovery does not count as an
attempt. Ages use monotonic elapsed milliseconds at the primary-save outcome.
A later failure preserves the previous successful-save time. Primary replacement
is the existing commit boundary; optional history-backup failures and subsequent
directory-sync warnings do not turn it into a failed save or strengthen its
power-loss guarantee.

#### `get-user`

Request `{"id":"42"}`. The result contains `config_revision`, `stats_revision`,
`accounting_time_ms`, `edit_token` and `user`. The `user` field contains exactly:

| Fields | Meaning |
| --- | --- |
| `id`, `gid`, `enabled` | Stored durable identity, group and enabled setting. |
| `name`, `email`, `notes`, `wireguard_allowed_ips` | Complete permitted strings; absent values are empty strings. No keys or credentials are included. |
| `record_stat_interval_ms` | Configured statistics interval. |
| `limit.traffic.u`, `.d`, `.total` | Stored upload, download and combined limits in charged quota bytes. |
| `limit.bandwidth.u`, `.d` | Actual logical bytes per second, upload/download independently; zero is unlimited. UserController shares each user's local allowance across lines and workers of one AuthenticationClient. |
| `limit.ips`, `.devices`, `.cons_in`, `.cons_out` | Stored limits; presence does not assert enforcement by every traffic node. |
| `time.created_at_ms`, `.expire_at_ms` | Existing wall-clock creation and absolute-expiry values. |
| `time.expire_after_first_usage_ms` | Relative-expiry duration. |
| `time.first_usage_at_ms` | Server accounting-clock first-use observation. |
| `usage.u`, `.d` | Cumulative charged usage accepted by this server. |

Zero/default values are explicit and retain their existing sentinel semantics.
`accounting_time_ms` is the current server accounting-clock reference, sampled
with the revisions and account. The view computes no derived expiry/admission
decision. Disconnected clients may retain unreported usage debt. Stored speed,
connection, IP and device gauges are not live synchronized statistics and are
excluded along with client-local accounting and runtime enforcement state.

A missing valid ID returns `not_found`. Complete details are never truncated:
a permitted record that exceeds the bounded operation returns `record_too_large`;
malformed stored UTF-8 returns `invalid_record_encoding`.

#### `get-user-with-password`

Grant this exact operation to operators who may read account passwords on the selected server.
Send the same `{"id":"42"}` body as `get-user`. The detail response adds `user.password`,
containing the stored plaintext, including any whitespace. The same size and encoding
checks apply to the complete detail. Ordinary `get-user` and list results omit this field.

#### `list-users`

`{}` starts a traversal with a default limit of 50. `{"limit":1}` selects an
integer limit from 1 through 100; continue with
`{"limit":50,"cursor":"<returned opaque cursor>"}`. The limit may change between
pages. Empty/null/malformed supplied cursors are errors.

```json
{
  "config_revision":"84",
  "edit_token":"000102030405060708090a0b0c0d0e0f0000000000000054",
  "stats_revision":"1902",
  "accounting_time_ms":"1800000000000",
  "total_users":"1200",
  "users":[{
    "id":"42","gid":"7","enabled":true,
    "name_preview":"Alice","name_preview_state":"complete",
    "traffic_limit":{"u":"0","d":"0","total":"1000000000"},
    "usage":{"u":"2500","d":"8000"},
    "time":{"expire_at_ms":"0","expire_after_first_usage_ms":"86400000","first_usage_at_ms":"1800000000000"}
  }],
  "next_cursor":"<returned opaque cursor>"
}
```

Summary fields are exactly those shown; use `get-user` for other permitted
configuration. `name_preview` ends at a complete UTF-8 codepoint within 256 bytes.
Its state is `complete`, `truncated`, or `invalid_encoding`; an invalid inspected
prefix produces a null preview and does not prevent traversal. The uninspected
tail of a large name is not validated, and listing does not scan email or notes.

Order follows the current collection, with no ID/name sort guarantee. Treat the
64-character cursor as opaque and process-local. Configuration revision changes,
including an accepted same-value edit or addition, make earlier cursors
`stale_cursor`; restart without a cursor. Restarting/recreating a server also
invalidates its cursors. Statistics-only changes and first-use observations do
not invalidate them; each page may report newer usage. Pages are not a frozen
traffic snapshot. With unchanged configuration, traversal visits each account
once. `next_cursor: null` marks the end.

The limit is an upper bound: response/memory limits can yield a smaller nonempty
page. No successful page skips unreturned records. If one summary cannot fit,
return `response_too_large`. Timeout/contention discards partial work rather than
returning a partial-success cursor.

#### `get-user-changes`

Grant this read-only operation independently on the exact target. Neither
`list-users` nor an administrative write permission grants it. Every part
requires a fresh gateway permission check. The feed exposes all public
summaries, accepted traffic, eligibility and aggregate activity on that target.
It omits edit tokens, raw addresses, producer identities and credentials.

| Request | Result |
| --- | --- |
| `{}` or `{"limit":64}` | Start a complete baseline at a fixed watermark. |
| `{"cursor":"<committed cursor>"}` | Read changes since that completed baseline or delta through a new fixed watermark. Also accepts `limit`. |
| `{"continuation":"<part token>"}` | Read the next part of the same frozen result. Supply no other fields. |

Both tokens are opaque 64-character lowercase hexadecimal strings. Keep them
separate from list cursors. The integer `limit` defaults to 256 and accepts 1
through 256. A smaller part can still have a continuation. Configure a gateway
response envelope of at least 8,192 bytes. Each result body is at most 256 KiB,
subject to the gateway envelope and working allowance.

**Applying a read.** Stage the parts privately. Check `mode` (`baseline` or
`delta`), contiguous `part` numbers starting at one, constant `watermark` and
`total`, and the final number of changes. Follow `continuation` while `cursor`
is null. Only the last part has a non-null `cursor` and null `continuation`.
Install the staged changes and that cursor together. A lost final part can be
requested again with its original continuation. A short read, failed request
or empty partial result cannot advance the committed position.

The `changes` array uses these forms. Match by **both** `id` and `membership`.
Every numeric result is a canonical unsigned decimal string.

- `kind: "replace"` includes a complete [list summary](#list-users) in `summary`
  and the metric fields below. A baseline contains one replacement per account.
- `kind: "metrics"` contains `id`, `membership`, boolean `eligible`, `usage` and
  `activity`. Replace the previous absolute charged counters `usage.u` and
  `usage.d` in bytes. Resets can lower them. Eligibility combines enabled state,
  expiry and traffic quota. Local capacity remains independent.
- `kind: "remove"` carries only `id` and `membership` besides the kind. Retire
  that exact membership. If a [deleted ID](#delete-user) is recreated before
  the next poll, process both the removal and the new replacement.

**Reading activity.** `server_time_ms` is wall time. `accounting_time_ms` is the
paired server accounting clock. One `coverage` object describes all activity at
the watermark. Its `duration_ms` is the common grid interval. `end_ms` identifies
the last completed interval on the accounting clock and `age_ms` gives its age
at capture. Both are null before the first window. Add local monotonic elapsed
time since requesting the first part to this age when evaluating freshness.
After three intervals, treat the sample as stale even if the transfer has only
just finished.

`expected`, `contributing`, `missing`, `late`, `incompatible` and `disabled` count
locations. The `state` is `healthy` with full coverage or `partial` with some
contributors. With no contributors it is `missing`, `stale` or `disabled`.
Display unavailable activity for the whole target in those states. Otherwise,
`activity` reports `upload_bytes_per_second` and `download_bytes_per_second` in
raw bytes per second, rounded down after aggregation. `connected_ips` adds
distinct IP counts at each location. `active_connections` counts connections,
including `unknown_source_connections` whose source cannot be counted as an IP.

A complete empty delta may still change coverage. A newly completed window
renews unchanged activity, including measured zero. When contributors return,
an omitted inactive membership has zero activity at those sites. Polling alone
does not extend the measurement lifetime. Coverage changes never alter usage.

**Recovery and bounds.** Multipart reads have a fixed 30-second lease. A
repeated continuation returns the same part or `expired_read`. On expiry,
discard staging and retry from the committed cursor. On `changed_identity`
(target, process or lineage change) or `resync_required` (history gap), start
a new public baseline. `invalid_cursor` indicates a malformed, mixed or altered
token. The operation retains 131,072 changes and admits baselines of up to
131,072 records. A larger table returns `resource_limit`. At most 128 leases
share a 128 MiB projection and selection budget. Completed reads can expire
early under pressure. `readers` reports `active` leases, retained `bytes`,
`expired` leases, `refused` captures and history `gaps` at capture. Retry
`busy` or `timeout` from the last complete position. A gateway `forbidden`
requires a new permission decision. No reader error requests producer data.

#### `update-user`

An editor needs explicit `get-user` and `update-user` permissions. Monitoring
permissions stay read-only; producer credentials and `allow-user-write` do not
grant access through APIServer. Read the account first and put its `edit_token`
in `if_match`:

```json
{
  "id":"42",
  "if_match":"000102030405060708090a0b0c0d0e0f0000000000000054",
  "patch":{
    "enabled":false,
    "limit":{"traffic":{"total":"1000000000"}},
    "time":{"expire_at_ms":"0"}
  }
}
```

Exactly `id`, `if_match` and a nonempty `patch` are required. Use snake_case and
`u`/`d` in this API; the existing producer protocol keeps its separate spellings.
A patch contains only the intended changed leaves. Omitted fields and siblings
remain unchanged. These leaves are editable:

| Patch leaves | Accepted values |
| --- | --- |
| `name`, `email`, `notes`, `wireguard_allowed_ips` | UTF-8 strings; empty string clears the field. Name uniqueness and Allowed-IP validation/overlap rules still apply. |
| `gid` | Canonical unsigned decimal string, including `"0"`. |
| `enabled` | JSON boolean. |
| `record_stat_interval_ms` | Canonical decimal string from `"0"` through INT_MAX. |
| `limit.traffic.u`, `.d`, `.total`; `limit.bandwidth.u`, `.d` | Canonical unsigned decimal strings; traffic is charged quota bytes, bandwidth is actual logical bytes per second. |
| `limit.ips`, `.devices`, `.cons_in`, `.cons_out` | Canonical unsigned decimal strings. |
| `time.expire_at_ms`, `.expire_after_first_usage_ms` | Canonical unsigned decimal strings, preserving zero sentinels and clock/duration semantics. |

Unsigned values allow zero and extend through UINT64_MAX unless the interval
range above is narrower. Signs, whitespace, leading zeros, fractions and overflow
are invalid. Account IDs remain nonzero. Empty nested objects, null, unknown or
duplicate keys, incorrect types and protected fields reject the whole request.
ID changes, passwords/derived keys, creation/first-use times, usage, statistics,
runtime reservations and accounting checkpoints cannot be patched. Do not send a
whole `get-user` result as a patch. Disabled and expired accounts remain editable.
Configuring a limit does not add enforcement support to other nodes.

Successful acknowledgement:

```json
{
  "id":"42",
  "config_revision":"85",
  "edit_token":"000102030405060708090a0b0c0d0e0f0000000000000055"
}
```

The supplied token must match both this server instance and its current
server-wide configuration revision. An unrelated account edit can cause
`conflict`; a token from an earlier server instance also conflicts. Every accepted
nonempty patch, including a same-value patch, increments the revision once and
returns that transaction's token. Statistics pushes and exact replay leave edit
tokens valid. Reusing an old token after success cannot apply the edit twice.

The response confirms a [store commit](#save-behavior). Delivery to
connected locations and enforcement follow independently. A disconnected
client continues using its cached policy until it reconnects.
Usage, first-use evidence, credentials, runtime state,
accounting checkpoints and `stats_revision` are preserved. The authorized producer
protocol continues sharing the same configuration revision; its preceding edits
can make tokens stale, and its later edits remain later writes.

Update bodies are limited to 32 KiB, four object levels and 64 lexical values.
Preparation, index work, deadlines and allocator charge are bounded before commit.
Renaming a record whose existing name exceeds the 32 KiB inspection allowance
returns `resource_limit`; other edits skip this index check. The journal includes the complete changed row. New Allowed-IP
index growth is capped at 1 MiB and the remaining working allowance. These are
operation bounds, not new database import limits. Expected refusals leave account
values, index membership and revisions unchanged; private reserved capacity may
remain. The compact acknowledgement is prepared before mutation, is bounded to
256 body bytes, and fits the gateway's minimum 1024-byte envelope even with a
maximally escaped request ID.

Node-result failure codes are `invalid_request`, `conflict`, `busy`, `not_found`,
`invalid_allowed_ips`, `name_exists`, `allowed_ips_overlap`, `resource_limit`,
`user_too_large`, `response_too_large`, `storage_unavailable`, `timeout` and `revision_exhausted`. A returned operation-level
failure means this edit did not commit. `conflict` does not include a fresh token:
reread and reconsider the intended changes. Configuration revision UINT64_MAX
refuses further API and producer configuration mutations before changing accounts.

A lost response, disconnect, late gateway timeout or other post-dispatch delivery
failure means **outcome unknown**: the edit may already have committed. Reread
first, compare the intended values using their normal semantics, including
normalized Allowed-IP strings, then decide whether another patch is appropriate.
Never automatically fetch a fresh token and replay the old patch. Request IDs
provide correlation, not deduplication, and there is no persistent idempotency or
recovery record. The example client performs no automatic write retries.

#### `create-user`

Creation requires its own exact `create-user` gateway permission. An editor's
`update-user` permission, producer credentials and protocol `allow-user-write`
do not grant it. A creator normally also needs `get-user` to inspect uncertain
outcomes. The caller supplies both a unique permanent account ID and the initial
password; no edit token is required:

```json
{
  "id":"43",
  "password":"example-only-secret",
  "config":{
    "name":"alice",
    "enabled":false,
    "limit":{"traffic":{"total":"100000000000"}},
    "time":{"expire_after_first_usage_ms":"2592000000"}
  }
}
```

**Omitting `config`, or supplying `{}`, creates an enabled account with unlimited
or unset zero policy limits and expiry.** Explicitly send `"enabled":false` for
staged provisioning. Defaults preserve ordinary fresh-account construction:

| Configuration leaves | Default |
| --- | --- |
| `name`, `email`, `notes`, `wireguard_allowed_ips` | Empty string. |
| `gid` | `"0"`. |
| `enabled` | `true`. |
| `record_stat_interval_ms` | `"120000"`. |
| `limit.traffic.u`, `.d`, `.total`; `limit.bandwidth.u`, `.d` | `"0"`. |
| `limit.ips`, `.devices`, `.cons_in`, `.cons_out` | `"0"`. |
| `time.expire_at_ms`, `.expire_after_first_usage_ms` | `"0"`. |

These are exactly the 18 public configuration leaves accepted by `update-user`,
with the same types, canonical integer ranges, zero meanings, name uniqueness
and Allowed-IP normalization/overlap checks. An empty top-level `config` is
allowed; supplied nested `limit`, `traffic`, `bandwidth` and `time` objects must
be nonempty. Configuration cannot supply identity, password, derived keys,
creation/first-use timestamps, usage, statistics, runtime state or checkpoints.
Configuring a limit adds no enforcement capability to other nodes.

The only root keys are required `id`, required `password` and optional `config`.
ID is a canonical nonzero unsigned decimal string through UINT64_MAX, preserving
values above JavaScript's exact integer range. Password is a nonempty UTF-8
string, preserved byte-for-byte without trimming, normalization or an additional
strength policy. Decoded NUL, malformed UTF-8, JSON numbers for integers, signs,
leading zeros, null, unknown/duplicate keys, protocol aliases and trailing input
are rejected. Root `if_match`, `edit_token` and `request_id` are invalid. The
complete node body is capped at 32 KiB, lexical depth four and 64 lexical values
including keys, checked before JSON-tree construction.

Credentials are derived using the ordinary SHA-224, SHA-256 and WireGuard helpers;
UUID identity exists only for a UUID-form password. Creation time is generated
by the server's wall-clock constructor. Usage, first-use timestamp, runtime
counters/reservations and client-local timing start empty or zero. Creation,
readback and synchronization do not count as first traffic. The creation acknowledgement and ordinary reads omit credentials. An operator with
`get-user-with-password` permission can retrieve the stored password.

Success returns exactly the ID and the revision/token of this transaction:

```json
{
  "id":"43",
  "config_revision":"86",
  "edit_token":"000102030405060708090a0b0c0d0e0f0000000000000056"
}
```

Creation increments configuration revision once, invalidating older edit tokens
and pagination cursors; statistics revision, all existing accounts and producer
checkpoints remain unchanged. Independent valid creations can both succeed,
and an unrelated edit does not itself invalidate a creation request. The token
returned by creation can be used for a subsequent conditional edit while current.

Creation is create-only. Existing ID yields `id_exists`, even for an identical
request; it never replaces an account or acknowledges a duplicate as replay.
With the collection locked, ID is checked before other duplicate classes.
Conflicting nonempty name yields `name_exists`; any duplicate SHA-224, SHA-256,
UUID or WireGuard identity yields `credentials_exist`, without identifying the
conflicting account. Different password text can share a derived identity.
Concurrent same-ID requests can return one success and `busy` or `id_exists`;
a later attempt with that ID returns `id_exists`.

Node failures are `invalid_request`, `id_exists`, `name_exists`,
`credentials_exist`, `invalid_allowed_ips`, `allowed_ips_overlap`, `busy`,
`resource_limit`, `user_too_large`, `creation_failed`, `storage_unavailable`, `response_too_large`, `timeout` and
`revision_exhausted`, in the usual fixed `{"error":{"code":"id_exists"}}`
shape. Backend/crypto or native-lock initialization refusal is `creation_failed`.
Earlier malformed-input, budget, backend or contention failures can precede
duplicate checking. A returned node-operation failure publishes no account.

Preparation, aggregate new storage/index allocation, scratch, temporary overlaps
and the actual result-pool allocation must fit the remaining handler working
allowance. `resource_limit` can require a larger existing APIServer
`handler_working_memory` setting; creation has no separate 1 MiB total-growth
limit. A name-map rehash additionally inspects stored names within a cumulative
byte-work budget equal to the supplied working allowance. Oversized legacy names
can therefore refuse growth; spare name-map capacity avoids this full scan.
Checks occur between bounded reserve stages; native rehash/crypto calls are
finite synchronous work, without a strict wall-clock latency guarantee. Capacity
reserved before a later refusal may remain private, while account membership,
counts, stable pointers and revisions remain unchanged. The 256-byte ACK and its
actual pool charge are reserved and rendered before publication; it fits the
minimum 1024-byte gateway envelope, including a maximally escaped correlation ID.

Success confirms a [journal commit](#save-behavior). Producer `AddNewUser`
retains synchronous checkpoint and rollback. Connected AuthenticationClients
receive the new account through a policy event. An offline client first
needs the retained change or a replacement image. Existing pending usage
remains intact. Success does not confirm delivery to every client.

A lost reply, disconnect, abandoned completion or post-dispatch gateway timeout
means **outcome unknown**. Retain the original ID and intended inputs, then read
`get-user` for that ID. If present, inspect the permitted configuration: existence
does not prove your request created it, and redacted reads cannot prove its
password after a competing creation. If absent, explicitly decide whether to
retry the same ID and original inputs; the first request may still be running.
Never automatically select another ID, replace an existing account, reset its
credentials or interpret `id_exists` as proof of earlier success. Outer request
IDs correlate replies. The caller allocates account IDs. Uniqueness covers
the current collection. Creating a previously [deleted ID](#delete-user)
starts a new membership. The server keeps no all-time registry of used IDs
or retry records for management requests.

#### `reset-user-traffic`

Grant `reset-user-traffic` on the selected AuthenticationServer. Read the account for its current
`edit_token`, then send exactly `{"id":"42","if_match":"<edit_token>"}`. The server sets
`usage.u` and `usage.d` to zero, preserving the account's quota limits and first-use/expiry times.
It returns the standard write acknowledgement with `id`, `config_revision` and `edit_token`.

The cutoff is the order in which the server accepts reports. An accepted batch stays acknowledged
across a reset. Previously unreported bytes count when a producer submits them, even if measured
earlier. AuthenticationClient learns the new baseline through an ordered reset
event or a replacement image that includes the reset.

Each accepted reset advances both revisions once, even when both totals are already zero.
Submitting the same token again returns `conflict`. Success marks the database dirty for
normal saving. If the reply is lost, reread the account before deciding whether to reset again.
A second reset with a fresh token would also clear any newly accepted traffic.

#### `delete-user`

Grant `delete-user` independently on the selected server. To suspend access
while keeping the account and its usage history, use
[`update-user`](#update-user) with `{"enabled":false}` in `patch`.
Deletion removes the account, its credentials and its accepted balances
from the current roster. Earlier checkpoints, journals and backups may
still contain the record.

Review the account with [`get-user`](#get-user). Supply exactly its
decimal ID and the 48-character `edit_token` from that read as `if_match`.
The request accepts up to 4,096 bytes, depth two and 16 lexical values.

```json
{"id":"42","if_match":"000102030405060708090a0b0c0d0e0f0000000000000056"}
```

The server checks the instance and configuration revision before looking
up the ID. A stale precondition returns `conflict`. With a current token,
an absent ID returns `not_found`. A successful [commit](#save-behavior)
advances `config_revision` once and preserves `stats_revision` and producer
checkpoints. The reply contains the ID, new revision and new edit token.

```json
{"id":"42","config_revision":"87","edit_token":"000102030405060708090a0b0c0d0e0f0000000000000057"}
```

Locations reject new logins for the retired membership and recheck its
active connections when they install the removal. A disconnected location
can continue using its cached table until it reconnects. A subsequent
[`create-user`](#create-user) for the same ID starts with a new membership
and zero usage. The [public reader](#get-user-changes) preserves the old
removal and the new replacement separately. [Usage replay](#usage-accounting)
can confirm an earlier charge without applying it to the new account.

Other node errors include `invalid_request`, `busy`, `timeout`,
`response_too_large`, `storage_unavailable` and `revision_exhausted`.
After a lost reply or gateway timeout, reread the ID. Absence establishes
only the current state. An existing account may already belong to a new
owner. Never automatically repeat a deletion with a fresh token.

#### `change-user-password`

This administrator operation needs its own exact APIServer permission. A password
administrator normally receives only `get-user` and `change-user-password` for
this server. Monitoring, editor, creator and producer credentials gain no
password-change access. Read the account first, then submit exactly:

```json
{
  "id":"42",
  "if_match":"000102030405060708090a0b0c0d0e0f0000000000000056",
  "password":"example-only-new-secret"
}
```

`id` is a canonical nonzero unsigned decimal string through UINT64_MAX.
`if_match` is the current 48-character lowercase hexadecimal edit token. The
caller chooses a nonempty UTF-8 `password`; decoded bytes are preserved without
trimming, case folding or Unicode normalization. There is no old-password
challenge, generation, strength/history policy or alternate `new_password`
spelling. Reject missing/extra/duplicate keys, incorrect types, nested objects,
null, BOM, malformed UTF-8/Unicode escapes, decoded NUL and trailing input.
The body is limited to 32 KiB, depth one and 16 lexical values including keys,
checked before JSON-tree allocation. Other operation/import limits are unchanged.

Both instance and server-wide configuration revision must match before the ID
is resolved. An unrelated edit or creation can produce `conflict`; statistics,
first-use observations and exact usage replay leave the token valid. A current
same-password assignment is accepted and advances configuration revision once.
It is not replay success; reuse of the previous token conflicts. Disabled,
expired and traffic-exhausted accounts remain administratively editable.

Success uses the existing compact mutation schema:

```json
{
  "id":"42",
  "config_revision":"87",
  "edit_token":"000102030405060708090a0b0c0d0e0f0000000000000057"
}
```

The result names this transaction's durable commit, without exposing plaintext
or derived values. It invalidates previous edit tokens and pagination cursors.
Configuration revision UINT64_MAX refuses before mutation; the preceding final
representable transition remains valid. The existing 256-byte acknowledgement
and maximum-envelope proof also apply here.

The server derives the same plaintext hash, SHA-224, SHA-256, UUID validity and
WireGuard public-key values as ordinary user construction. It changes only
credentials and their four index memberships. The account's address, ID, count,
order, name/group/enabled/contact metadata, policy, Allowed-IP configuration,
creation/first-use times, statistics, traffic and reservations remain intact.
`stats_revision` and producer epochs/sequences/digests do not change.

Credential uniqueness covers every valid derived identity belonging to other
accounts; `credentials_exist` reveals no conflicting account or key. A matching
identity already owned by the target is allowed. UUID semantics follow password
parsing: plain-to-UUID adds the UUID identity, UUID-to-plain removes it, and
UUID-to-another-UUID replaces it. Different case spellings of the same UUID keep
that UUID identity: they conflict across accounts but are allowed for the same
account. The new exact plaintext matches and a different previous plaintext no
longer matches. Derived identities whose bytes changed stop resolving; an
unchanged UUID identity can remain usable after a textual case change. This is
not a blanket promise that every textual password change revokes every protocol
identity. It adds no WireGuard integration.

Preparation and credential derivation happen once before shared locking. The
credential operation tries state, collection and target configuration write
locks and uses reserved index capacity. The journal also takes a bounded
copy of the affected account, including its statistics. The existing password must
have a cached owned length of at most 32 KiB, admitted under the existing locks without rescanning the old
plaintext; a larger imported value returns
`resource_limit` without change. This is an operation bound, not a database import
restriction. New external passwords still receive bounded validation. Deadline checks remain before and after
precommit; replacement cleanup still performs work proportional to the replaced allocation. The prepared/decoded secret copies and replaced object-layer plaintext are securely wiped on their
owned cleanup paths. Raw transport and configuration buffers are not comprehensively wiped.

Expected node errors are `invalid_request`, `conflict`, `not_found`,
`credentials_exist`, `busy`, `resource_limit`, `user_too_large`, `password_change_failed`,
`response_too_large`, `storage_unavailable`, `timeout` and `revision_exhausted`. They use the fixed error
body, and a returned node-operation failure guarantees this invocation did not
commit. Budget, parsing, crypto and contention refusals can precede duplicate
checking. The reserved ACK is rendered before commit; subsequent reply loss
cannot roll the credentials back.

Connected clients switch credentials on installation of the policy event.
Offline clients continue to enforce their cached credentials until resumption or
image installation. Continuous memberships retain pending traffic, immutable
attempts, first-use evidence and age, expiry projections and reservations. Existing admitted
connections continue accounting and policy enforcement; a password change does
not force their termination. Their original handles can still release migrated
reservations. Success does not prove immediate global revocation or that every
client refreshed.

Treat the [journal](#save-behavior) and backups as sensitive even after a
password change. They can retain earlier passwords. The server does not
keep a retry-result cache for management commands.

A lost/invalid reply, disconnect or post-dispatch gateway timeout leaves the
outcome unknown. Keep the intended ID/password securely and reread the account
for current public values and an edit token. **Redacted reads cannot prove which
password is stored**; an advanced revision can also come from another edit.
Explicitly decide whether to submit the same desired password with the new token.
A successful resubmission establishes it at that transaction's commit point,
without proving the earlier outcome or preventing later authorized changes.
On conflict, reread and reconsider again. Never automatically fetch a token,
replay a write or generate a different recovery password. Request IDs remain
correlation only, with no retry-result cache or replay shortcut.

#### Bounded snapshots and errors

Reads run on the calling event worker, acquiring the server, collection, user
configuration and statistics locks without waiting. The changes reader takes
exclusive server ownership to freeze and expire reads. Contention returns
`busy`, including while an existing save holds the state write lock. A busy
query does not indicate database failure. Values are copied coherently under the
locks, then locks are released before rendering; no user pointer escapes.
Status is constant-size, detail uses the ID index and listing inspects at most
the requested page. Account result bodies are capped at 256 KiB, further bounded
by gateway response/working-memory allowances and deadlines.

Operation failures have a nonzero node result code and a small body such as
`{"error":{"code":"busy"}}`; the outer gateway `error` remains null. Codes are
`invalid_request`, `not_found`, `invalid_cursor`, `stale_cursor`, `busy`, `timeout`,
`record_too_large`, `response_too_large` and `invalid_record_encoding`, as
applicable. Gateway authentication, permission, timeout and encoded-envelope
errors retain the [APIServer](../APIServer/description.md) contract. Retries and restarting a
stale traversal are caller-controlled.

A producer keeps unreported traffic for a retired membership separate from
any new account with the same ID. See [usage accounting](#usage-accounting).

## Advanced behavior

### Logic Explanation

The server owns one authoritative table and store-level `config_revision` / `stats_revision` counters, initially 1.
Configuration mutations bump the former. Every newly accepted usage batch bumps the latter once, including a
zero-byte first-use observation; an exact replay creates no additional commit. Independent point
reads share the state read lock. Enrollment, saves, mutations and producer
snapshot operations serialize through the store writer. Reads can proceed against
the preceding committed state while usage or enrollment flushes to disk.

#### Control Identity And Sessions

Configured `auth-clients` names must be unique. Independent client processes must use distinct names. Sessions hold
bearer tokens, permissions, idle time and an association with their authenticated configured identity. Idle expiry
(default 600000 ms, swept on worker 0 every 60000 ms) and replacement remove sessions but preserve the identity's
accounting checkpoint. A valid-token request refreshes activity, including permission-denied requests.

The [handshake](#authenticate-module) binds one authenticated connection
to its producer. Use an all-zero envelope token to enroll. The server
issues a token for the current connection and a separate accounting epoch. A reconnecting running client includes `epoch` in Authenticate to resume it.
A missing or superseded checkpoint returns `accounting-continuity-lost`; it is never silently initialized for a retry.
Fresh enrollment without an epoch replaces the checkpoint and invalidates previous sessions for that identity.
Only a failed name/secret match returns `authentication-failed`. After a valid match, capacity or token/epoch
generation refusal returns `session-unavailable`. This transient error preserves any old session, epoch and
checkpoint, and the client's already usable cache and pending accounting while it reconnects with bounded backoff.
`Authenticate` inside an already authenticated envelope is rejected with `already-authenticated`. Credential failures are counted process-locally and logged at most once per five seconds with the total count, without caller-controlled names or secrets; they do not occupy audit queue slots.

#### Usage Accounting

`PushUserStats` carries a single producer's immutable batch of already
charged traffic deltas. For example, a producer can send this body.

```json
{"epoch":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sequence":1,"users":[{"id":42,"membership":7,"up":10,"down":0,"first-usage-at-ms":1792252800000}]}
```

All displayed fields are required. The producer's epoch is 64 hexadecimal
characters. Sequence starts at 1 and never wraps. Each batch contains 1 to
4,096 unique user IDs. IDs, membership generations and first-use times
are positive. Both deltas may be zero for first use. Integers accept
plain tokens through INT64_MAX and decimal strings through UINT64_MAX.
Parsing rejects unknown or duplicate decoded keys, invalid UTF-8, NUL,
trailing data and more than three nested containers or 45,063 lexical
values, including keys.

The server checks the configured producer, epoch, sequence and SHA-256 of
the exact uncompressed JSON. An identical replay of its last accepted
attempt succeeds even if a member has since been retired. A new report
must be the next sequence. All entries must identify current memberships
before any deltas apply. Clamp first-use observations to the server
accounting clock and keep the earliest positive observation. A reset
clears accepted balances and preserves the producer checkpoint. Later
accepted traffic counts even when it accrued before the reset.

An Ok response identifies the `epoch`, `sequence` and 64-character hexadecimal
`digest` of the accepted attempt. It also reports `balance-revision` and
`users` in original request order. Each row has `id`, `membership`, and the
absolute accepted totals `up` and `down` for that membership. These row
values and the balance revision use decimal strings. A retired row omits
both counters. A replay returns the current balances, which can reflect
a later reset. The client keeps newer local increments and ignores older
balances. A successful ACK alone requires no replacement image.

The [local usage journal](../AuthenticationClient/description.md#usage-journal) retains exact retry
evidence across producer restarts when configured. Independent locations
must use distinct producer identities. Preserve the journal and resolve
conflicting lineage or checkpoint evidence before resuming billing.

Traffic-serving nodes use AuthenticationClient handles and copy-out APIs; they never receive borrowed user pointers.
Credential eligibility checks enabled state, expiry and cumulative traffic. Live connection/IP admission remains local
to one client runtime; saved gauge values do not reserve or exhaust live capacity. The protocol has no encryption of
its own. It carries producer credentials and full user records, including user credentials. Untrusted remote links
require authenticated encryption with server identity verification. A supported composition is
`AuthenticationClient -> TlsClient -> TcpConnector` with `TlsClient` settings `{"sni":"auth.example.com","verify":true}`,
paired with `TcpListener -> TlsServer -> AuthenticationServer` using the server certificate and key. The loopback
examples describe local deployment. A response MAC alone would not protect confidentiality.

### Request And Response Framing

Upstream payload bytes are buffered as a stream. The request envelope is:

- 4-byte unsigned big-endian body size
- 64-byte session token
- request payload bytes

The body size is the number of bytes after the size prefix, so it includes the 64-byte token plus the request payload.
For an unauthenticated `Authenticate` request, the token is ignored and may be all zero bytes. Every other request
requires a valid session token issued by `Authenticate`. If a message uses a valid session token, it must not contain an
`Authenticate` frame.

The request payload contains one or more request frames:

- 1-byte request type
- 4-byte (32-bit) correlation ID
- 4-byte unsigned big-endian request data length
- request data bytes

The entire envelope is validated before any request executes, including a maximum of 64 frames. Frame 65 rejects
all siblings without applying earlier mutations. A malformed envelope closes the borrowed logical connection;
verbose mode provides bounded diagnostics without unconditional per-frame warnings.

After the four-byte length and 64-byte token arrive, a currently valid token
permits the ordinary message limit. A subscription token belongs to the line
that negotiated it.
Without one, frame payload is limited to 16 KiB, excluding the outer 68 bytes; an oversized declaration closes
immediately without waiting for its body. Tokens are revalidated at dispatch. Large messages whose token was replaced
or expired close without executing. Small raw stale-token requests receive a
correlated `authentication-required` reply. A compressed request always requires
a live negotiated session before decoding.
The session at envelope entry governs all siblings. A successful Authenticate does not authorize sibling requests.

Each module returns a response frame. A subscription also delivers streamed replies and independent events.

- 1-byte response type
- 4-byte (32-bit) correlation ID copied from the request
- 4-byte unsigned big-endian response data length
- response data bytes

After all request frames in one message are processed, the server combines all response frames into a single response
payload and sends it with the response envelope:

- 4-byte unsigned big-endian body size
- 8-byte unsigned big-endian configuration revision
- 8-byte unsigned big-endian statistics revision
- response frame bytes

Both revisions start at `1` in a new store and survive restarts. Configuration-changing requests such as `AddNewUser` and
`UpdateUser` increment the configuration revision. Traffic-stat updates increment the statistics revision when they
accept a new batch, including a first-use-only or zero-traffic batch. Exact replay does not change either revision.

#### Producer compression

A producer advertises `"brotli":true` in its uncompressed `Authenticate`.
The corresponding `Session` confirms negotiation in bit 0 of its flags byte.
If either peer disables compression, the connection uses raw frames throughout.
Each sender can still choose raw delivery on any negotiated connection.

Only a single frame in its own envelope can be compressed. Eligible request
types are `PushUserStats` and `Live`. Eligible responses are `Users`, `Policy`
and `Ok`. The top bit of the type byte selects Brotli, except that `0xff`
always means an uncompressed error. The envelope, correlation and revisions
stay outside compression. The frame data length counts the following bytes.

1. Four bytes containing the original data length as an unsigned big-endian integer.
2. One complete independent Brotli stream with `WBITS` at most 18 (a 256 KiB window).

The data length including this prefix must be strictly smaller than the original
length. Both are bounded by 1 MiB. A sender uses the raw representation if
compression would expand the message. An invalid stream, trailing data, a
length mismatch or use without negotiation closes the connection before
dispatch. Digest verification and parsing operate on the original data.

### Modules

Modules live under `tunnels/AuthenticationServer/modules/`.

Request types:

- `1`: `ping`
- `2`: `GetUserBySHA256Hex`
- `3`: `GetUserBySHA256Base64`
- `4`: `GetUserBySHA256`
- `5`: `GetUserByPassword`
- `6`: `AddNewUser`
- `7`: `UpdateUser`
- `9`: `GetUsersPage` (`GetAllUsers` C alias)
- `10`: `Authenticate`
- `11`: `PushUserStats`
- `12`: `GetUserBySHA224Hex`
- `13`: `GetUserBySHA224Base64`
- `14`: `GetUserBySHA224`
- `15`: `Live`
- `16`: `Installed`

Response types:

- `0`: ok
- `1`: `pong`
- `2`: user
- `3`: users database
- `4`: session and negotiated capabilities
- `5`: policy event
- `6`: resumed subscription
- `255`: error

`Authenticate` is public. Every other module requires a valid session token. User lookup and full-table pull modules
also require `allow-user-pull`; user create/update modules require `allow-user-write`; `PushUserStats` and `Live` require
`allow-stats-push`. Neither write permission implies the other. Opcode `8` is unsupported and receives the ordinary
`unknown-request-type` error.

#### Authenticate Module

Send a raw type 10 frame with a zero envelope token. Use the same producer
name across reconnects and include the previous 64-character hexadecimal
`epoch` to resume. A fresh enrollment looks like this.

```json
{"name":"edge-1","secret":"long-random-secret","sync":2,"brotli":true}
```

All four fields are required. The server rejects incompatible peers with
`unsupported-sync-protocol`. Authenticate data allows 16,375 bytes, depth two
and eleven lexical values including keys. After a refusal, only delivery
of the error may continue. A second enrollment on a live session fails.

The 190-byte, uncompressed `Session` response (type 4) has these fields.
Offsets start at the first response data byte.

| Offset | Bytes | Value |
|---|---:|---|
| 0 | 64 | Connection token, lowercase hexadecimal |
| 64 | 64 | Accounting epoch, lowercase hexadecimal |
| 128 | 32 | Store lineage, lowercase hexadecimal |
| 160 | 16 | Opaque server run ID |
| 176 | 1 | Protocol value 2 |
| 177 | 1 | Flags, bit 0 confirms the bounded Brotli profile |
| 178 | 8 | Accounting clock in milliseconds, unsigned big-endian |
| 186 | 4 | Measurement interval in milliseconds, unsigned big-endian. Zero disables live reporting |

Send the token only on this connection. The producer preserves the epoch
and unacknowledged billing evidence independently of the connection.
A conflicting lineage or checkpoint requires reconciliation.

#### Ping Module

The `ping` module expects request data equal to `ping` and returns response data equal to `pong`. The response preserves
the original 4-byte (32-bit) correlation ID.

If ping receives other request data, it returns an error response frame with the same correlation ID.

#### GetUserBySHA256Hex Module

The `GetUserBySHA256Hex` module expects request data containing exactly 64 hexadecimal characters, representing a
SHA-256 digest. Uppercase and lowercase hex are accepted.

If a user with that SHA-256 password digest exists, the module returns response type `2` and response data containing
the full serialized user JSON object.

If the hex input is malformed or no user matches the digest, it returns an error response frame with the same
correlation ID.

#### GetUserBySHA256Base64 Module

The `GetUserBySHA256Base64` module expects request data containing a standard padded base64 string that decodes to a
32-byte SHA-256 digest. For a SHA-256 digest this is normally 44 base64 characters.

If a user with that SHA-256 password digest exists, the module returns response type `2` and response data containing
the full serialized user JSON object.

If the base64 input is malformed or no user matches the digest, it returns an error response frame with the same
correlation ID.

#### GetUserBySHA256 Module

The `GetUserBySHA256` module expects request data containing exactly the raw 32 bytes of a SHA-256 digest.

If a user with that SHA-256 password digest exists, the module returns response type `2` and response data containing
the full serialized user JSON object.

If the raw digest size is wrong or no user matches the digest, it returns an error response frame with the same
correlation ID.

#### GetUserBySHA224Hex Module

The `GetUserBySHA224Hex` module expects request data containing exactly 56 hexadecimal characters, representing a
SHA-224 digest. Uppercase and lowercase hex are accepted.

If a user with that SHA-224 password digest exists, the module returns response type `2` and response data containing
the full serialized user JSON object.

If the hex input is malformed or no user matches the digest, it returns an error response frame with the same
correlation ID.

#### GetUserBySHA224Base64 Module

The `GetUserBySHA224Base64` module expects request data containing a standard padded base64 string that decodes to a
28-byte SHA-224 digest. For a SHA-224 digest this is normally 40 base64 characters.

If a user with that SHA-224 password digest exists, the module returns response type `2` and response data containing
the full serialized user JSON object.

If the base64 input is malformed or no user matches the digest, it returns an error response frame with the same
correlation ID.

#### GetUserBySHA224 Module

The `GetUserBySHA224` module expects request data containing exactly the raw 28 bytes of a SHA-224 digest.

If a user with that SHA-224 password digest exists, the module returns response type `2` and response data containing
the full serialized user JSON object.

If the raw digest size is wrong or no user matches the digest, it returns an error response frame with the same
correlation ID.

#### GetUserByPassword Module

The `GetUserByPassword` module expects request data containing the exact plaintext password lookup key without a trailing
NUL. The payload must be non-empty and must not contain embedded NUL bytes. Its limit is the existing producer
request-data cap (16 MiB), subject also to the enclosing message geometry; there is no separate 1,024-byte password cap.
Exact Unicode/whitespace bytes are retained. API body and prepared old-password working limits remain separate.

For `Socks5Server`, that lookup key is the SOCKS username, a literal `:`, and the SOCKS password. For example, SOCKS
credentials `alice` and `alice-secret` are looked up as `alice:alice-secret`.

If a user with that password exists, the module returns response type `2` and response data containing the full
serialized user JSON object.

If the password payload is malformed or no user matches the password, it returns an error response frame with the same
correlation ID.

All password and digest lookup modules admit the complete compact JSON size before copying the matched user's strings.
The JSON must fit the 16 MiB response payload limit minus its 9-byte frame header. A record one byte over that limit
returns `response-too-large`; it is never truncated. Invalid stored string encoding returns `user-json-serialize-failed`.
The collection remains locked through the bounded copy so a concurrent removal cannot invalidate the selected account.

#### AddNewUser Module

The `AddNewUser` module expects request data containing a JSON object for one user, using the AuthenticationServer user
format described above. The submitted user must contain a non-zero unique `id`/`user-id`.

The module validates the complete payload before constructing credentials: UTF-8 must
be valid, object keys must be unique after decoding, raw/decoded NUL is forbidden,
and only JSON whitespace may follow the object. Before tree allocation, nesting is limited to four containers and lexical values to 256 (including object keys). Malformed input leaves users,
configuration revisions and database files unchanged. Valid Unicode password bytes
and the `password`/`pass` aliases retain their normal meaning. It then checks that
the user can be created and that the new user's id, name, and password hashes do not
conflict with existing users. If validation passes, the user
is added to the in-memory database and the users file is saved immediately through the private atomic commit sequence. Bulk administrative imports should use the bounded `create-user` management operation for journaled creation. Producer `AddNewUser` intentionally retains its per-account save-before-ack durability.
If that immediate save fails, the module attempts to roll back the in-memory add and returns a save error.

On success it returns response type `0` and response data equal to `user-added`.

If validation or saving fails, it returns an error response frame with the same correlation ID. If the file save fails
after the in-memory add succeeds, the module attempts to remove that user from memory and returns
`database-save-failed`.

`storage-unavailable` reports rejected user storage/index capacity or failure to initialize the native locks for a
copied user. Heap exhaustion terminates the process instead of producing an error response.

#### UpdateUser Module

`UpdateUser` takes a configuration patch with a required nonzero exact unsigned 64-bit `id`. For example:

```json
{"id":42,"name":"Alice"}
```

If an administrator read 100 bytes and a batch added 10 more, this name edit leaves 110 bytes intact. No password or
full exported user is submitted. Omitted fields, including siblings inside nested objects, retain their stored values:

```json
{"id":42,"limit":{"traffic":{"total":1073741824}},"time":{"expire-after-first-usage-ms":86400000}}
```

This changes only total traffic quota and the expiry duration; upload/download quotas, other limits, absolute expiry,
creation/first-use time and all counters stay intact.

| Editable leaf | Type |
| --- | --- |
| `name`, `email`, `notes`, `wireguard-allowed-ips` | String; empty string clears it under existing index/CIDR rules |
| `gid` | Exact unsigned 64-bit integer |
| `enabled` | JSON boolean |
| `record-stat-interval-ms` | Exact nonnegative integer through INT_MAX. Independent of `live-interval-ms`. |
| `limit.traffic.up`, `.down`, `.total` | Exact unsigned 64-bit integers |
| `limit.bandwidth.up`, `.down` | Exact unsigned 64-bit integers |
| `limit.ips`, `.devices`, `.connections-in`, `.connections-out` | Exact unsigned 64-bit integers |
| `time.expire-at-ms`, `.expire-after-first-usage-ms` | Exact unsigned 64-bit integers |

Dotted paths mean nested objects. Zero clears the corresponding limit/expiry. Integer tokens through INT64_MAX and
decimal strings through UINT64_MAX are supported; negatives, fractions, decimal/exponent tokens and overflow reject.
At least one editable leaf is required. Null, empty supplied containers, unknown/case-variant/alias keys, duplicate
decoded keys, malformed UTF-8, raw/escaped NUL, excessive nesting and trailing non-whitespace data reject the whole
patch. Parsing admits at most four nested containers and 64 lexical values, including object keys, before allocating a JSON tree. `stats`, passwords/hashes/credentials, alternate IDs, runtime/client-view fields, creation time and first-use time
are forbidden, including their top-level aliases. A valid field alongside a forbidden one does not apply.

Name and Allowed-IP indexes are prepared before commit. Unknown ID, duplicate name, invalid/overlapping CIDR and
expected capacity refusal change no account fields, logical indexes, revisions or accounting checkpoint. Successful
patches return type `0`, `user-updated`, and increment only `config_revision` exactly once under server write
serialization. They journal the updated record. Independent patches preserve one another's omitted
fields; for the same field, the latest accepted value wins. No expected-revision precondition is required.

#### Statistics Ownership

Account traffic counters and traffic limits use charged quota bytes. AuthenticationClient applies its configured
`traffic-multiplier` to new measured bytes before reporting; AuthenticationServer never applies another multiplier.
Other producers and database imports must also supply charged usage. At the default multiplier of `1`, charged and
measured bytes are equal. Aggregates from different rates cannot be converted back to actual network traffic; speed
and other nontraffic statistics keep their own units.

| Value | Owner and current rule |
| --- | --- |
| Cumulative charged upload/download bytes | Server aggregate; remote changes use accepted deduplicated batches. Config patches preserve it. |
| First-use timestamp | Earliest nonzero accounting observation from authorized producers, clamped to accounting receipt time. Config patches preserve it. |
| Creation timestamp | Creation/import metadata, preserved by ordinary edits. |
| Limits, enabled flag, expiry policy | Account configuration changed through explicit patch leaves. |
| Active connections and IP reservations | Each location enforces and releases its own reservations. |
| Stored or imported IP, device, connection and speed statistics | Historical fields. Neither admission nor the live feed consults them. |
| Raw delivered bytes, current IP and connection counts | Each [Live](#live-module) report supplies a replaceable sample for the reporting location. |

The server aggregates active measurements for [get-user-changes](#get-user-changes).
Only a complete interval can renew gauges and rates. A missing location
contributes no evidence of zero. The same IP present at two locations counts
twice. The server receives counts only and cannot deduplicate addresses across
locations. Device identity is outside the measurement protocol.
The management operation `reset-user-traffic` clears accepted upload and
download totals and leaves the measurement interval intact.

#### GetUsersPage Module

Request 9 starts a subscription on the authenticated line. Require
`allow-user-pull`, a nonzero correlation ID and the last confirmed accounting
checkpoint. The initial request contains at most 1,024 bytes.

```json
{"epoch":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sequence":"0","digest":"0000000000000000000000000000000000000000000000000000000000000000"}
```

On reconnect to the same run, add the decimal-string `after` with the last
installed policy revision. If history covers that position the server sends
`Resumed` (type 6) with an unsigned big-endian 64-bit high-water mark, then
the events after that position. If history has expired, the server streams a
fresh image. A conflicting checkpoint returns `accounting-continuity-lost`.
An unresolved usage attempt must settle before the request.

A cold or replacement stream uses this one correlation for every `Users`
response (type 3). The following example describes an empty data page.

```json
{
  "instance":"000102030405060708090a0b0c0d0e0f",
  "epoch":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "sequence":"0",
  "digest":"0000000000000000000000000000000000000000000000000000000000000000",
  "config-revision":"1",
  "stats-revision":"1",
  "policy-revision":"0",
  "commit":"2",
  "server-time-ms":"1767225600000",
  "accounting-time-ms":"1767225600000",
  "total":"0",
  "position":"0",
  "count":"0",
  "cursor":"000102030405060708090a0b0c0d0e0f00000000000000010000000000000000",
  "complete":true,
  "validated":false,
  "users":[]
}
```

Every traversal receives a fresh 16-byte `instance`, rendered in lowercase
hexadecimal. The `cursor` concatenates that value, the snapshot's configuration
revision and the next position in fixed-width hexadecimal. Check each cursor
as it arrives. The server sends subsequent parts without a round trip.
No client continuation requests are needed. Each page carries fresh server
wall and accounting clock samples. The revision pair in its envelope can
be newer than the captured pair in the page.

`users` contains exactly `count` complete account records, including credentials
and `membership`. Pages target 256 KiB with framing and at most 128 rows.
One exceptional row can fill the 16 MiB response payload after accounting
for the frame and metadata. No accepted record may depend on truncation.
Capturing the table takes O(N) under the state lock. Sessions can share
encoded rows with identical configuration and statistics revisions.
`snapshot-max-bytes` bounds all captures including scratch.
A refused capture returns `snapshot-resource-limit`.

After the last complete data page comes a validation page. It uses
`position` equal to `total`, count zero, an empty users array, both flags
true and one additional decimal string, `high-water`. This is the last
policy change to apply before publication. Keep the prior cache usable
while receiving a replacement. A stalled stream closes after 60 seconds
of output pressure. Image transfer has a 120-second limit in addition
to the snapshot idle lease.

#### Policy events and Installed

A `Policy` event (type 5) uses correlation zero. Each event carries
`revision`, `cut`, `commit`, `server-time-ms` and `accounting-time-ms` as
decimal strings. The `user` object replaces one membership. A retirement
uses `id` and `membership` in place of that object. The cut names the last
usage sequence from this location already incorporated in the event.
Install only a contiguous suffix. A warm client can apply revocations during
a transfer. The server repeats the suffix after terminal validation so
the privately built table also includes the changes.

Send `Installed` (request 16) with the latest installed revision as eight
unsigned big-endian bytes. The server replies with an empty `Ok`.
This updates lag diagnostics. Only a usage acknowledgement can retire
an accounting attempt.

#### PushUserStats Module

Request 11 requires `allow-stats-push`. See [usage accounting](#usage-accounting)
for the body and ACK. Permission, epoch, sequence and input failures return a
correlated Error. A batch that would charge a missing or superseded membership
receives a JSON refusal with `error` set to `usage-accounts-missing`. The body
contains the attempted `epoch`, `sequence` and `digest`, current
`checkpoint-sequence` and `checkpoint-digest`, and a nonempty `missing-ids`
array. Numeric values are decimal strings. Only a verified proof permits the
producer to release this attempt and rebuild at the same sequence for surviving
memberships. Retired members' charges remain isolated.

#### Live Module

Every authorized producer gets a grid interval and server accounting-clock
reference in its Session reply. Zero interval in that reply disables live
reporting. For each complete interval, send request `15` with the current
session token. A single-part report looks like this.

```json
{"seq":"1","end":"1700000000500","duration":500,"elapsed":500,"part":0,"last":true,"rows":[["7","3","0","5000000",2,15,0]]}
```

- `seq` is positive and increasing within the session. `end` is the aligned
  end in server accounting milliseconds. Both are canonical unsigned decimal strings.
- `duration` is the nominal interval in milliseconds, at least 50 and a whole
  divisor of the server grid. Optional `elapsed` gives the measured monotonic
  duration in milliseconds, defaulting to `duration`.
- Number `part` from zero. Keep sequence and timing identical across parts.
  Set Boolean `last` only on the final part. Use one final empty `rows` array
  for a healthy idle location. Incomplete windows cannot clear previous gauges.
- Rows contain ID, membership, raw upload bytes and raw download bytes as
  canonical unsigned decimal strings, then distinct IP count, connection
  count and optional count of connections without a usable source IP
  (default zero). Gauges, duration, elapsed and part are plain unsigned 32-bit
  JSON integers. Do not send IP addresses.
- Each part permits up to 4,096 rows and 1 MiB of JSON. A report permits
  100,000 distinct IDs. The server acknowledges each valid part with an empty
  `Ok` frame. Superseded or stale observations can be discarded. A malformed
  body, part gap or capacity refusal returns `invalid-live-window`,
  `invalid-live-part` or `live-resource-limit`, respectively.

For example, the row above and a second producer reporting 2,000,000
download bytes, one IP and eight connections in the same half-second
yield 14,000,000 download bytes per second, three IP presences and 23
connections. With traffic multipliers 2 and 1, the separate charge is
12,000,000 download bytes.

## Implementation details

### Lifecycle Behavior

On upstream `Init`, `AuthenticationServer` initializes its per-line buffer state and sends downstream `Est` toward the
previous tunnel.

Producer envelopes execute store mutations before reads under their selected state lock. Correlate replies by ID;
response order need not match input order. On upstream payload, it buffers bytes, extracts every complete outer message, processes each contained request frame,
and sends one combined response message downstream with `tunnelPrevDownstreamPayload()`.

The server borrows the stream. Registered cleanup detaches the
subscription, invalidates the session, cancels deferred output and
releases parser and reply storage. A local error such as an oversized
message requests close with `tunnelCloseFrom(t, line)`. Only the
initialized path toward the owner receives orderly Finish. Abort skips
ordinary Finish and runs the same cleanup.

Before sending a queued chunk, the owning worker waits for earlier chunks
to reach the receiver and checks current output pressure. A blocked writer
requests one retry when the path reopens. Line and server reservations remain
charged until delivery settles or the endpoint retires.

### User Database Performance

- SHA-256 is the canonical plaintext-password lookup key. A password lookup
  derives SHA-256 once and resolves through the SHA-256 hash index; there is no
  fallback scan over the user table, so both hits and misses are average O(1).
  The exact plaintext comparison after an index hit is the authoritative,
  collision-safe check.
- All keyed lookups (SHA-224, SHA-256, UUID, WireGuard public key, durable id,
  non-empty name) are average O(1); WireGuard Allowed-IP address lookup and
  range-overlap detection are O(log M) through an ordered interval index.
- Accounting retains only the last sequence/digest per configured client; synchronization retains shared, globally bounded encoded snapshots and emits one bounded page at a time.
- `Ping` and credential lookups share the server state read lock and may execute
  concurrently. A mixed producer envelope uses the strongest lock required
  by its modules. The store writer serializes mutations and session retirement.
  [Journal flushes](#save-behavior) can release the state lock while the
  previous committed view remains visible.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainEnd` &#124; `kNodeFlagNoChain` |
| `can_have_prev` | `true` |
| `can_have_next` | `false` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayer4Stream` |
| `layer_group_next_node` | `kNodeLayerNone` |
| `required_padding_left` | `0` bytes |
