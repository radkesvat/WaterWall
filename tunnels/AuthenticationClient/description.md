<!--
Documentation version: 164
Sync note: Any change to this file must also be applied to WaterWall/WaterWall-Docs/docs/02-noderefs/AuthenticationClient.mdx and WaterWall/WaterWall-Docs/i18n/fa/docusaurus-plugin-content-docs/current/02-noderefs/AuthenticationClient.mdx, and all files must keep the same documentation version.
-->

# AuthenticationClient

## Overview

`AuthenticationClient` is the frontend side of the Waterwall authentication database protocol. It is a chain-head control
node: when the tunnel starts it creates one internal control `line_t` on worker 0, sends that line upstream to its next
node, authenticates with `AuthenticationServer`, pulls the authoritative users table, and periodically keeps the session
alive and pushes local traffic counters.

It is not a data pass-through tunnel. Other tunnels use its internal API from
`include/AuthenticationClient/interface.h` to read users or add traffic to the local table.

## Typical placement

### Expected Chain

Local loopback client-side chain:

```text
AuthenticationClient -> TcpConnector
```

The connector path should reach an `AuthenticationServer`. The client sends protocol bytes upstream with
`tunnelNextUpStreamPayload()`. Responses come back through the normal downstream direction into
`AuthenticationClient`.

`AuthenticationClient` owns the control line it creates. Because it is the line creator, it is also the only tunnel that
destroys that line.

## Minimal practical example

Node fragment; define the referenced neighbors and peers in the same deployment.

Define `auth-db` as the control path to AuthenticationServer and configure a matching `edge-1` credential there. Replace `long-random-secret` on both sides. This is a database control connection, separate from user payload traffic.

The control protocol carries credentials and user passwords. Untrusted remote links require an authenticated encrypted transport with server identity verification; the direct in-process or loopback examples do not provide that protection.

```json
{
  "name": "auth-client",
  "type": "AuthenticationClient",
  "settings": {
    "name": "edge-1",
    "secret": "long-random-secret"
  },
  "next": "auth-db"
}
```

See [Configuration](#configuration) for defaults and conditional requirements and [Usage and troubleshooting](#usage-and-troubleshooting) for complete examples and operational limits.

## Configuration

### Required JSON Fields

#### Top-level fields

- `name` `(string)`
  A user-chosen name for this node. Other nodes, such as `Socks5Server`, use this value when they reference the
  authentication client.

- `type` `(string)`
  Must be exactly `"AuthenticationClient"`.

- `next` `(string)`
  Required. The next node must lead to an `AuthenticationServer`, either directly or through transport/client tunnels
  such as `TcpConnector`, `TlsClient`, or other chain components.

#### `settings`

- `name` `(string)`
  Authentication client name sent to `AuthenticationServer`. This is a control-plane credential name and must match one
  entry in the server's `settings.auth-clients` array.

- `secret` `(string)`
  Authentication client secret sent with `settings.name`. This is not a traffic user's password.

### Settings Reference

Required settings:

```json
{
  "name": "edge-a",
  "secret": "shared-secret"
}
```

Optional settings:

```json
{
  "ping-interval-ms": 60000,
  "pull-interval-ms": 0,
  "push-interval-ms": 500,
  "reconnect-interval-ms": 5000,
  "request-timeout-ms": 120000,
  "compression": "brotli",
  "compression-min-bytes": 1024,
  "max-pending-requests": 64,
  "sync-max-users": 100000,
  "sync-max-bytes": 268435456,
  "traffic-multiplier": 1,
  "verbose": false
}
```

The ping, pull, push, reconnect and request timeout settings accept plain JSON integers from `0` through `2147483647` (`INT_MAX`).
`max-pending-requests` accepts integers from `1` through `2147483647`.
Defaults apply only when a setting is absent. Present values with fractions, decimal or exponent spelling,
strings, `null`, or values outside the range are rejected at startup; they are never rounded or wrapped.
The existing meaning of an explicitly configured `0` is preserved for each interval. Duplicate recognized settings are rejected,
and `verbose` accepts only a JSON Boolean.

`compression` defaults to `"brotli"`. Set it to `"none"` on either peer to disable
[producer compression](../AuthenticationServer/description.md#producer-compression) for
both directions. The client attempts compression on eligible request bodies
at least `compression-min-bytes` bytes long. This setting accepts a plain JSON
integer from `0` through `1048576` and defaults to `1024`. Zero removes the
sender's size threshold. Bodies over 1 MiB always travel raw.

On an initialized control line with writes permitted, `ping-interval-ms` sends `Ping` after authentication.
Before authentication, it retries `Authenticate` if no such request is outstanding.

`pull-interval-ms` defaults to `0`. A positive value schedules a check for
a missing initial table. Once a table is installed, policy delivery and
reconnect recovery keep it current. An explicit `authenticationclientRequestPull()`
during a traversal remembers one later traversal.

`push-interval-ms` defaults to `500`. It schedules `PushUserStats` independently
of first use, explicit requests and required recovery. Zero disables only
periodic pushes. A late timer combines missed periods and keeps the original
cadence. Usage acknowledgement alone never triggers an image.
See the [local journal](#usage-journal) for accounting during outages.

`reconnect-interval-ms` controls reconnect delay after the control transport closes. A value of `0` queues a retry for a later loop turn. Repeated retry requests preserve the first positive deadline. Credential rejection has a minimum one-second delay and participates in exponential backoff, even when the configured reconnect interval is zero.

`request-timeout-ms` closes and reconnects the control line if any request stays pending longer than the configured
time using an independent worker-0 deadline timer, even with ping/pull/push disabled. The deadline starts at
request submission. For `Authenticate`, it includes time queued downstream during connection setup or a transport
handshake. A value of `0` disables the timeout.

`max-pending-requests` is a request-admission ceiling. A full table retains desired pulls, pushes and catch-up work
until a matching response frees capacity; it does not repeatedly build batches, warn or arm a short retry timer.
The response is semantically validated and enrollment/ACK/error processing finishes before queued work resumes.
Local send rollback schedules a deferred continuation; stale correlations release no capacity. With request timeout
and optional jobs disabled, an unanswered request may wait indefinitely without busy retry.

`verbose` enables focused debug logs for the control-line lifecycle, reconnect decisions, timer ticks, and
request/response correlation flow. It does not log secrets, session tokens, passwords, or raw users JSON.

### Live measurements

Omit `live-interval-ms` to follow the server's measurement interval, normally
500 ms. A positive override must be a plain JSON integer from 50 through
60,000 milliseconds. Use a whole divisor of the server interval, such as
250 ms for a 500 ms server. An incompatible interval disables measurements
for that session and logs a warning. A value of `0` disables client reporting.
Set `live-disabled` on this producer at the server as well to exclude it from
expected coverage. The server can also disable reporting for this location.

Each complete window reports raw upload and download bytes, distinct local IP
counts, active connections and the number lacking a usable source address.
A connected idle user can show zero speed and positive occupancy. An empty
window confirms zero activity. The first clock boundary after authentication
discards earlier bytes so reconnects cannot turn offline usage into a live
speed spike. The client keeps at most one outgoing window and replaces unsent
samples at the next boundary. Charged usage follows its own retry schedule.

### Local Per-User Bandwidth

UserController enforces each user's `limit.bandwidth.u` and `.d` as actual logical bytes per second, with zero unlimited.
All lines, controllers and workers referencing this AuthenticationClient share each user's independent directional budget.
Different clients and users are independent; no distributed allowance is implied. Queued bytes are charged only at onward
handoff, while first positive arrival starts first-use expiry even before forwarding. Runtime buckets and fair-turn tickets
migrate across edits of the same membership and remain outside JSON, snapshots and persistence. Multipliers affect quota only. Per user in one AuthenticationClient, queues permit 4 MiB logical bytes,
8 MiB allocation charge and 1024 direction tickets. Per AuthenticationClient the limits are 64 MiB, 128 MiB and 16384
tickets, with independently accounted byte/charge and ticket registries. These are not cross-client budgets.

### Traffic Multiplier

`traffic-multiplier` is an optional JSON number inside `settings`, defaulting to `1`. It accepts values from
`0.001` through `1000` with up to three effective decimal places. For example, `2` charges 2 GB of quota for 1 GB
of measured traffic, `1.5` charges 1.5 GB, and `0.5` charges 0.5 GB. Zero, negative values, strings and unsupported
precision are rejected at startup. The value is fixed for the lifetime of this AuthenticationClient instance.

The same multiplier applies to upload and download for every user and protocol referencing this instance.
`UserController` and other traffic callers pass actual measured bytes to AuthenticationClient. The client converts each
new measurement to charged usage exactly once, before updating local quota counters and checking limits. This also
applies while offline. It never multiplies totals received from AuthenticationServer or already charged pending batches,
retries, acknowledgements and catch-up debt. AuthenticationServer aggregates the reported charged bytes unchanged.

Calculation uses integer arithmetic and a separate fractional remainder for
each membership and direction. At `0.5`, two one-byte uploads together charge
one byte. A one-byte download keeps its own half-byte remainder. Remainders
survive reconnects and edits of the same membership, including credential
changes. A configured client journal also records these fractions on flush.
Account JSON and usage reports carry only whole charged bytes. A new
membership starts with zero carry. Saturating counters never wrap.

First-use expiry starts on the first positive measured traffic, even when a discounted charge has not yet accumulated a
whole byte. Login and zero-byte calls do not start it. Existing expiry and reservation rules are unchanged.

Account traffic totals, traffic limits, and unacknowledged byte totals in status use **charged quota bytes**, not physical
network bytes. A combined total from clients with different multipliers cannot reconstruct actual traffic. Bandwidth,
speed, connection/IP counts, and first-use timestamps are not multiplied. Use separate AuthenticationClient instances
with distinct producer identities when different traffic-serving chains need different rates.

## Usage and troubleshooting

### Configuration Example

Minimal in-process authentication chain:

```json
{
  "name": "auth-client",
  "type": "AuthenticationClient",
  "settings": {
    "name": "edge-1",
    "secret": "long-random-secret"
  },
  "next": "auth-db"
}
```

Local loopback transport example:

```json
{
  "name": "auth-client",
  "type": "AuthenticationClient",
  "settings": {
    "name": "edge-1",
    "secret": "long-random-secret",
    "ping-interval-ms": 60000,
    "pull-interval-ms": 0,
    "push-interval-ms": 500,
    "reconnect-interval-ms": 5000,
    "request-timeout-ms": 120000,
    "max-pending-requests": 64,
  "sync-max-users": 100000,
  "sync-max-bytes": 268435456,
    "traffic-multiplier": 1,
    "verbose": false
  },
  "next": "auth-server-connector"
}
```

```json
{
  "name": "auth-server-connector",
  "type": "TcpConnector",
  "settings": {
    "address": "127.0.0.1",
    "port": 9000,
    "nodelay": true
  }
}
```

The authentication protocol carries the client credentials and the full user table, including user passwords.
Untrusted remote links require an authenticated encrypted transport with server identity verification. For example,
change the authentication node's `next` to `auth-tls`, and insert this supported TLS wrapper before the connector:

```json
{
  "name": "auth-tls",
  "type": "TlsClient",
  "settings": {"sni": "auth.example.com", "verify": true, "alpns": []},
  "next": "auth-server-connector"
}
```

Point the connector at that server's TLS listener. The server composition is
`TcpListener -> TlsServer -> AuthenticationServer`; `TlsServer` uses `cert-file` and `key-file` for a certificate valid
for `auth.example.com`. `verify:true` verifies the chain and hostname. The bare `127.0.0.1` example above is local.

Configured credentials must fit an Authenticate data payload of 16,375 bytes after JSON escaping, including a
64-byte resume epoch. Oversized values fail startup without truncation.

The `settings.name` and `settings.secret` pair must match one entry in the upstream `AuthenticationServer`
`settings.auth-clients` array:

```json
{
  "name": "edge-1",
  "secret": "long-random-secret",
  "allow-user-pull": true,
  "allow-stats-push": true,
  "allow-user-write": false
}
```

Traffic-serving nodes reference the client by node name. For example, `Socks5Server` uses the already configured
`AuthenticationClient` like this:

```json
{
  "name": "socks-server",
  "type": "Socks5Server",
  "settings": {
    "auth-client-node-name": "auth-client",
    "connect": true,
    "udp": false
  },
  "next": "outbound-tcp"
}
```

`AuthenticationClient` is not placed in the data path for `Socks5Server`. It runs its own control connection and exposes
the pulled users table through its internal API.

### External Status API

APIServer exposes the registered read-only `status` operation on worker 0. Its request and response content type is
`application/json`, encoded as UTF-8. Send `{}` for basic status or `{"include_accounting":true}` for aggregate accounting.
Unknown or duplicate fields, non-Boolean options, malformed JSON and trailing input return a bounded operation error.

Basic status includes `traffic_multiplier` as the configured exact decimal JSON number, even without accounting sampling.
It reports `can_authenticate` and `blocking_reason` separately from `connected`, `authenticated` and
`sync_phase`. The `connected` flag reflects downstream transport `Est`. A validated `Session` can set
`authenticated` while `connected` is still false. `sync_phase` can report `authenticating` while
`Authenticate` is in flight before `Est`. A valid cache can admit new traffic during an outage.
Explicit credential rejection can block admission while `users_loaded` remains true.
Blocking precedence is stopping, not started, continuity error, journal failure, credential rejection,
unusable cache/clock, then none. Queue/in-flight flags, unresolved batch sequence/count/size, remaining request/retry
limits, applied/observed revisions and success/failure history are included.
`applied_config_revision` and `applied_stats_revision` describe the last full
image. Ordered policy changes and acknowledged balances can advance after
that image. `retained_catchup_slots` counts retained obligations,
while `orphan_debt_count` counts obligations for retired or absent memberships. An otherwise idle client with only
these obligations reports `sync_phase: "orphan_debt"`; it does not repeatedly schedule unsendable batches.

When captured usage or first-use observations await their next batch, `sync_phase` is `catchup_pending`.
Capture, required refresh and in-flight operations retain their more specific phases. An `idle` client may still have
local traffic waiting for its next periodic push.

Success ages track validated authorization, installed table/clock and committed matching usage ACK separately. They survive
reconnect. Unknown ages are `null`; monotonic zero is valid. The bounded latest failure uses a fixed code and operation,
never server error text. Historical failure does not imply a current admission block. ACK age measures elapsed time since the last validated server confirmation.
`journal_enabled`, `journal_failed` and `journal_failures` show local persistence
health. `journal_flush_age_ms` is the time since this process last committed
a journal record, or `null` before the first successful write. Idle checks
without changes do not write. An active failure reports `journal_failure`
when it is the highest-priority admission block.

`accounting_state` is `not_requested`, `available` or `unavailable`. Only an available requested sample includes
`locally_unacknowledged_upload_bytes`, `locally_unacknowledged_download_bytes` (both in charged quota bytes), `usage_user_count`,
`first_use_observation_count`, `accounting_lower_bound`, `sampling_started_ms` and `sampling_finished_ms`. A lost ACK may mean
the server has already applied some locally unacknowledged usage. Every unsigned 64-bit value is a decimal JSON string.
No tokens, epoch, raw batches, account identifiers, names, passwords, hashes or IP lists are returned.

Accounting sums unsent, queued and unconfirmed charges once per membership,
including isolated obligations for retired accounts. Saturation of the summed
debt sets `accounting_lower_bound`. The detailed read releases the control
mutex and pins the cache while sampling each account coherently. A deadline
can leave accounting unavailable while preserving basic status. Read requests
never change counters, retry state or synchronization scheduling.

## Advanced behavior

### Communication Model

`AuthenticationClient` uses one long-lived control line, not one line per request or per job.

On startup, worker 0 creates a single internal `line_t` and sends `Init` to the next tunnel. In a normal chain such as
`AuthenticationClient -> TcpConnector`, that one WaterWall line becomes one outbound transport connection to the
server-side chain. All authentication, ping, pull, and push requests are framed as protocol messages over that same line.

Separate operations do not open separate connections. Timer-driven sync, explicit `authenticationclientRequestPull()`,
explicit `authenticationclientRequestPush()`, and the initial authentication flow all enqueue request messages on the
same control line. Responses are matched to requests by `correlation_id`, so multiple replies can be recognized even when
more than one request is pending on the same transport.

The client keeps the control line open while the downstream transport stays alive. If that transport closes, downstream
`Finish` closes and destroys the owned control line, clears the active session token, clears pending request state, and
schedules reconnect. The next connection starts with a new `Authenticate` request; the old token is not reused by the
client. The server releases the subscription when it observes the close.

The local users table remains available as a cache under the admission policy. Server synchronization on a
new control line begins after the client validates its `Session` response.

### Wire Protocol

The protocol intentionally matches `AuthenticationServer`.

Request message:

```text
u32 body_len
u8[64] session_token
request_frame...
```

Request frame:

```text
u8 request_type
u32 correlation_id
u32 request_data_len
u8[request_data_len] request_data
```

Response message:

```text
u32 body_len
u64 config_revision
u64 stats_revision
response_frame...
```

Response frame:

```text
u8 response_type
u32 correlation_id
u32 response_data_len
u8[response_data_len] response_data
```

All integer fields on the wire are big-endian. The client sends one request frame per message. The parser accepts one to
64 response frames per message and matches each frame by correlation id. Policy events use correlation zero and do
not settle any request. Only an installed policy revision is a resume position.
The response envelope carries the latest configuration and statistics revisions
for diagnostics.

### Startup Flow

On `onStart`, the tunnel queues startup work to worker 0.

Worker 0 then:

1. Arms the periodic ping and sync timers.
2. Creates the owned control line.
3. Initializes this tunnel's per-line state before calling the next tunnel.
4. Sends `tunnelNextUpStreamInit()`.

When the next tunnel's `Init` returns with the owned control line alive, the client can submit `Authenticate` with a zero
session token. If the next tunnel paused writes, submission waits for `Resume`.

Send `name`, `secret`, `"sync":2` and the Boolean `brotli` capability.
Include `epoch` to resume billing. Validate the
[190-byte Session response](../AuthenticationServer/description.md#authenticate-module)
before using the new token, server clock or codec. The client checks the
store lineage and accounting epoch against local journal state. It settles
any retained attempt before asking for the account image or a policy suffix.
A stale response cannot replace the enrolled epoch.

### Paged Synchronization

`GetUsersPage` (request 9) starts synchronization. The initial request carries
`epoch`, decimal-string `sequence` and the 64 lowercase hexadecimal digits of
the last acknowledged usage `digest`. At enrollment the sequence is `"0"`
and all digest digits are zero. Replay any unresolved usage batch first.
A contradictory checkpoint stops automatic synchronization and preserves debt.

A warm client reconnecting to the same server run adds `after` with its installed
policy revision. If the server still retains the necessary history, it returns
`Resumed` with a big-endian unsigned 64-bit high-water mark and sends changes
after that revision. Missing history requires a replacement image. An ordinary
usage ACK requires no image.

For an image, the server streams `Users` responses (type 3) with the request's
correlation ID. Ordinary pages target 256 KiB including framing and contain at
most 128 users. A larger first record can occupy one page up to the 16 MiB
response payload limit less metadata and frame overhead. No fields are
truncated. A whole table may span more than 16 MiB.

`sync-max-users` defaults to `100000` and `sync-max-bytes` to `268435456`.
Both accept positive exact JSON integers representable on the host. The byte
charge is the sum of the received JSON user object lengths, including internal
whitespace, excluding page metadata, separators and array delimiters.
The client checks the declared total before importing rows and allocates as
pages arrive. A replacement releases the previous row's charge. The settings
also constrain [ledger capacity](#usage-journal). Indexes, JSON parsing and
overlapping active, baseline and staged tables require additional memory.

Each page identifies one traversal with a 16-byte `instance` and a 64-digit
lowercase hexadecimal `cursor`. The cursor encodes that instance, the fixed
configuration revision and the next position. All pages carry
`config-revision`, `stats-revision`, `policy-revision`, `commit`, `total`,
`position`, `count`, `complete`, `validated`, `epoch`, `sequence`, `digest`,
`server-time-ms`, `accounting-time-ms` and credential-bearing `users`. The
64-bit metadata use exact decimal strings. The envelope's current revisions
may be newer than the immutable snapshot.

After the last data page, the server sends a terminal response with
`validated: true`, zero count, an empty users array and a finite `high-water`.
An empty database still has one complete data page before validation.
The client requires every policy change through the terminal mark before
publishing staging. A control interruption, invalid page or capacity refusal
discards staging and preserves any usable cache. New usage batches wait
during replacement. Local accounting continues.

Repeated failed synchronization uses a monotonic retry streak. Page failures and credential refusals wait at least one
second. The first ordinary transport retry retains `reconnect-interval-ms`, including a force-queued zero delay. Repeated failures start at `max(reconnect-interval-ms,1000)` and double to
`max(base,60000)`, with additive jitter from zero through one quarter of that delay. The effective deadline also honors
the stats-refusal floor of 30 seconds (or a larger configured interval). Requests, Resume, timers and first use cannot
bypass it; independent retry wakeups work with optional intervals zero. Session, Pong and intermediate pages do not reset
the streak; complete installation does. Status exposes `sync_retry_streak`, `sync_retry_remaining_ms`,
`sync_retry_failure`, `orphan_debt_count`, `traversal_active`, `sync_staged_users`, `sync_staged_bytes` and `sync_total_users` without secrets.

### Local Users Table

The initial table contains every account, including disabled, expired and
quota-exhausted users. Each row has a nonzero durable ID and a membership
generation. The client validates credential indexes and rejects overlapping
`wireguard-allowed-ips` ranges. It projects expiry with each row's own paired
server and local receipt times. It publishes the validated table, baseline
and installed revision together under the client write lock.

The server pushes ordered `Policy` events with correlation ID zero. Each
carries a replacement row or an explicit removal. A replacement changes only
the affected account and indexes. An installed duplicate has no effect. A
gap cannot advance the installed revision. During warm replacement the
previous cache remains available and receives urgent revocations.

Continuous membership preserves reservations, first-use evidence, fractional
traffic carry, shaping tickets and outstanding charged usage even when the
password changes. The accepted balance excludes subsequent local usage.
A reset clears only charges accepted by the server before that reset. An old
ACK cannot undo it. On retirement, the client retains unreported usage in a
separate ledger. Recreating the ID with a new membership cannot inherit
the old owner's charges or connections.

### Cached Admission And Local Expiry

`authenticationclientCanAuthenticate()` separates account admission from control-session readiness. Before the first
valid table and clock pair, during stopping, while a configured journal cannot flush, after terminal continuity failure, or after an explicit correlated
Authenticate `authentication-failed` response, new admissions reject. A validated successful Session clears that
credential-rejection block; disconnects, malformed responses, timeouts and `authentication-required` do not clear it.
`session-unavailable` reports a transient server capacity or token/epoch generation failure after credentials
matched. It uses the generic remote-error reconnect path, preserving usable cached admission and pending accounting.
`GetState()` and `IsReady()` continue to describe the control session. Password, SHA224, SHA256, UUID, exported
WireGuard-key lookup and connection admission recheck availability under control-mutex then users-lock ordering.

After initial synchronization, the last valid RAM cache has no age timeout. New and existing connections continue
through ordinary outages/re-authentication, subject to cached enabled status, quotas, expiry and local connection/IP
reservations. A malformed refresh retains the old cache. Credential rejection blocks new admission while existing
streams keep accounting and cached enforcement. Every reused HTTP request is a new admission; an in-flight exchange
or CONNECT stream continues. Administrative changes take effect when the corresponding policy event or image is installed.

These limits are local knowledge: two disconnected clients each seeing 80 GB of a 100 GB quota may each consume
20 GB, producing 120 GB after reconciliation. Neither quotas nor connection/IP reservations become strict global limits.
Already-accounted usage remains acceptable after a server disablement or lower-limit edit.

Every users page requires canonical exact `server-time-ms` and positive `accounting-time-ms`. Missing/invalid metadata rejects
the refresh without client-wall-clock fallback. Absolute dates use server wall time. The server accounting clock starts
at `max(wall-ms, 1)` once, then advances by fresh server monotonic elapsed time, independently of later wall corrections.

On first nonzero measured local upload/download, even when the charge rounds to zero, accounting samples fresh
monotonic time inside the user write lock and records an explicit valid local origin (including zero) and a positive immutable accounting-clock estimate. Login, reservation,
zero-byte calls and refresh rebasing never start it. Observation, counters and expiry decision share user-then-stats
locks; a null notification output does not suppress evidence. The elapsed age survives ACK, reconnect, repeated pulls,
omitted canonical first-use fields and duration-zero policy. Earlier canonical observations can increase age.

A duration edit recomputes only relative expiry from retained age. A future imported origin remains future until reached
or superseded by earlier real use. Absolute expiry is projected separately; an unchanged date keeps the earlier old/new
deadline, while explicit date edits/clears recompute only that component. The earlier enabled component governs payload
checks and the UserController sweep, including offline. Checked, saturating arithmetic never turns expired-at-zero into
unlimited access. Generic copies and JSON exclude anchors, ages, report markers and reservations. Migration requires both durable ID and membership continuity.

Cross-machine clock conversion is an estimate affected by transit/serialization delay and oscillator drift. Local
countdowns retain elapsed age. Runtime host-suspend semantics remain unchanged; Linux CLOCK_MONOTONIC excludes suspension.
The [usage journal](#usage-journal) can retain unreported first-use evidence. Live reservations remain local to the process.

### Usage Journal

Set `journal-path` to a nonempty local filename in a private writable directory
to recover accounting across client process restarts. For example, add
`"journal-path": "/var/lib/waterwall/edge-a.wal"` to this client's settings.
Give each independent producer a distinct configured name and journal.
The process also owns a sibling `.lock` file. A bad path, conflicting owner,
corrupt complete transaction or different producer identity prevents startup.
Omitting the setting keeps accounting in RAM and loses unreported usage and
retry evidence on client exit.

The journal records the authoritative store lineage, accounting epoch,
confirmed checkpoint, exact attempt, unsent charged increments, fractional
remainders and first-use evidence. The client must still install an initial
account image before admitting traffic. A conflicting lineage or checkpoint
requires operator reconciliation. Preserve the journal and investigate the
uncertain attempt before using another store. A historical copy of a client
journal can cause a replay conflict.

A 500 ms timer flushes recent charges even when the producer link is offline
or periodic reporting is disabled. A crash can lose changes since the last
successful capture, including worker scheduling and storage delays. Transmitting
an attempt requires a successful flush. A disk refusal suspends new admissions
and reports. Existing connections continue to accumulate local debt until
storage recovers. The client retries every 500 ms. If rollback also fails,
it keeps the journal locked and retries with a complete replacement from
RAM. No further submission or new admission can proceed until persistence
succeeds. The unflushed interval can grow without bound during a disk outage.
Normal shutdown attempts a final flush after drain.

The journal compacts at 128 MiB with a hard 256 MiB file limit. Keep space
for the replacement. The ledger admits at most the smaller of 500,000 and
`floor(sync-max-bytes / 384)` memberships, including retained debt and
replacement overlap. A publication that cannot fit preserves the previous
cache and all debt.

### Stats Push

The client reports charged upload and download deltas for each active
ID and membership. See the [request and ACK fields](../AuthenticationServer/description.md#usage-accounting).
A single attempt can contain up to 4,096 unique accounts. Waiting entries
keep their FIFO position across batches. The same producer retries the
exact uncompressed JSON until an ACK matches its epoch, sequence and SHA-256
digest or the server proves rejection. Compression and correlation ID may
change between retries.

An ACK replaces the confirmed part of each surviving balance. Later local
production remains outstanding. For example, a confirmed total of 117 and
3 more bytes produced during the attempt make 120 visible locally. A reset
covering the confirmed attempt leaves 3. An older ACK cannot reverse the
reset. A matching ACK requires no table refresh.

A correlated `stats-push-not-allowed` keeps cached admission under cached enabled/expiry/quota and local capacity rules.
It retains the exact unresolved batch, first-use evidence and all debt. Other nonterminal push errors, including
`invalid-usage-batch`, `usage-digest-failed` and unknown errors, also retain the batch without assuming whether it committed.
The client reconnects and reauthenticates after a monotonic cooldown of at least 30 seconds, or the configured reconnect
interval when larger. One due retry is scheduled even when every periodic interval and the reconnect interval are zero;
traffic, explicit requests and Resume cannot bypass it. A Session does not clear reporting refusal; only the retained
batch's matching ACK clears it. Status reports bounded `stats_push_denied` or `stats_push_rejected` failure classes and
the actual retry/debt state. Remote error diagnostics escape at most 128 input bytes and explicitly mark truncation.

A correlated `usage-accounts-missing` error carries a JSON proof with `epoch`, attempted `sequence` and `digest`,
`checkpoint-sequence`, `checkpoint-digest`, and nonempty `missing-ids`. Numeric values are decimal strings. The client
checks the exact retained bytes, enrolled epoch, preceding checkpoint and membership of every missing ID before
releasing the rejected attempt. No baseline, sequence or debt is consumed. It retains the missing obligations separately,
blocks admission and forwarding for those memberships, and preserves normal release
of reservations and shaping tickets. Surviving IDs can reuse the uncommitted
sequence. Unknown, malformed or mismatched errors preserve the uncertain batch.

On reconnect, authenticate with the retained epoch and replay the pending
attempt before installing a new image. A missing checkpoint or conflicting
replay stops automatic reconciliation. A verified retirement keeps a former
owner's debt separate even when another account receives the same ID.
Usage accumulated before a reset but first accepted afterward counts once.
Quota overshoot during an outage remains chargeable in full.

## Implementation details

### Internal API

The internal Waterwall API is exposed through:

```c
#include "AuthenticationClient/interface.h"
```

This is intentionally separate from `api.c`, which is the external program API pattern used by all tunnels.

Other tunnels must not receive or cache raw `user_t *` pointers from `AuthenticationClient`. Instead they use
`user_handle_t` from `ww/objects/user_handle.h`, which contains:

```text
users_generation
user_id
```

A handle identifies a nonzero user ID and the generation at lookup. Each
image installation and policy replacement advances the table generation.
`UserHandleIsLive` and ongoing traffic enforcement accept an older generation
only within the same continuous membership. `UserToJson`, `UserGetStats` and
`UserAddTraffic` require the current generation. For these operations resolve
a fresh handle after a change. A new generation also invalidates unfinished
UUID candidate enumeration.

The `WithResult` wrappers preserve detailed lookup failures. The `WithProfile`
variants copy identity strings with the handle. Release them with
`authenticationclientUserProfileClear()`. `UserObservePayload` starts first use
without charging. `UserCommitDelivery` charges forwarded bytes after bandwidth
admission. `UserBandwidthRegister/SetEligible/Cancel/Reserve/Release/Preview`
manage directional fair turns and retained costs. `UserAccountTraffic` records
immediate measured traffic.

Available internal operations:

```c
authenticationclientGetState(t)
authenticationclientIsReady(t)
authenticationclientCanAuthenticate(t)
authenticationclientUsersGeneration(t)
authenticationclientGetUserByPassword(t, password, &handle)
authenticationclientGetUserBySHA224(t, sha224, &handle)
authenticationclientGetUserBySHA256(t, sha256, &handle)
authenticationclientGetUserByUUID(t, uuid, &handle)
authenticationclientGetUserByWireGuardPublicKey(t, publickey, &handle)
authenticationclientUserHandleIsLive(t, &handle)
authenticationclientUserToJson(t, &handle)
authenticationclientUsersToJson(t)
authenticationclientUserGetStats(t, &handle, &stats)
authenticationclientUserAddTraffic(t, &handle, upload, download)
authenticationclientUserTryAdmitConnection(t, &handle, &ip_key, now_ms)
authenticationclientUserReleaseConnection(t, &handle, &ip_key)
authenticationclientUserAccountTraffic(t, &handle, upload, download, now_ms)
authenticationclientUserShouldClose(t, &handle, now_ms)
authenticationclientRequestPull(t)
authenticationclientRequestPush(t)
```

`authenticationclientUserToJson()` and `authenticationclientUsersToJson()` are trusted full exports containing
credentials, including plaintext passwords. They return new `cJSON` trees owned by the caller, who must delete them.
The whole-table helper allocates and copies every account while holding table and collection read locks. Use existing
redacted status/projection APIs for public diagnostics. Stats are copied into caller storage. Traffic updates are applied through the handle's durable id; the caller
never mutates a `user_t` directly. Both traffic helpers accept actual measured upload/download bytes; callers must not
pre-multiply them. Stats copy-outs contain charged usage.

Use local monotonic milliseconds for `now_ms`. Removal and recreation
establish a fresh generation floor. A retired handle cannot release another
membership's reservations. Each shaping ticket still settles its own client
budget. UserController schedules an owner-worker recheck when an installed
policy revokes an account. The periodic sweep also checks idle lines.

`authenticationclientRequestPull()` and `authenticationclientRequestPush()` use the current control line. Foreign
callers queue work to worker 0. Desired jobs coalesce while an authenticated session is unavailable, writes are
paused or another synchronization operation blocks them. A pull cannot replace the baseline during an unresolved
push, and a push cannot overtake an active pull.
A retained uncertain batch replays before a replacement image. A successful ACK alone requires no image.
A server refusal of a replacement image permits reports against the installed baseline between retries. A malformed or interrupted stream requires a new session. A due failed-refresh retry takes a turn
before another new batch, and otherwise a waiting push precedes ordinary pulls.
Credential eligibility checks enabled state, expiry and traffic quota; saved connection, IP, device and speed gauges do
not block lookup. Live capacity is reserved separately by the atomic runtime admission helper.

### Timers

All protocol timers live on worker 0, the same worker as the owned control line:

`live.timer` cuts [measurement windows](#live-measurements) independently of
the usage journal and billing. Each boundary releases unresolved measurement
correlations before the next report. Earlier request deadlines still apply.

`journal_timer` captures recent charges independently of the connection whenever `journal-path` is configured.

`ping_timer` submits eligible `Ping` or `Authenticate` requests on the initialized control line.

`sync_timer` wakes for the earlier of the enabled pull and push deadlines. Each deadline advances by whole multiples
of its own interval, so a delayed callback does not shift the schedule.

`reconnect_timer` preserves the first positive retry deadline, rechecking actual monotonic due time. Zero-delay
retries use queued work, never recursive opening from Finish. A mutex-protected latch is published before queue
submission; run or cancellation settles it once. Cancellation touches no worker-owned line, pool or timer.

`request_timer` tracks the earliest outstanding request independently of the optional jobs, publishing its deadline
before Payload so synchronous replies/Finish are safe. Matching replies settle only their own requests.

Timers are detached in `onWorkerQuiesce` for worker 0, before owner drain, because timer deletion must happen on the same
worker event loop that owns the timer.

### Lifecycle And Line Safety

The control line's `AuthenticationClient` line state contains the downstream response read stream and its parser reentry guard. It is initialized
before `tunnelNextUpStreamInit()` and destroyed before the client propagates an upstream finish or destroys the owned
line.

Downstream `Finish` means the next side closed the transport. The client:

1. Removes the active control-line pointer under the control mutex.
2. Clears session token, authenticated state, in-flight flags, and pending requests.
3. Destroys this tunnel's line state.
4. Destroys the owned line.
5. Preserves an unresolved usage batch and outstanding catch-up debt, then schedules reconnect unless stopping or in continuity error.

When the client itself closes the control line, such as during worker-0 shutdown or malformed response handling, it
destroys its local line state first, then sends `tunnelNextUpStreamFinish()`, then destroys the owned line. The outward Finish does not callback toward its sender.

Response payload parsing holds a temporary line reference. If a re-entrant callback closes the line, the parser stops and
returns without touching destroyed line state.

### Direction Ownership

The client sends all requests upstream:

```c
tunnelNextUpStreamInit()
tunnelNextUpStreamPayload()
tunnelNextUpStreamFinish()
```

It receives server responses from downstream callbacks:

```c
AuthenticationClient::DownStreamEst
AuthenticationClient::DownStreamPayload
AuthenticationClient::DownStreamPause
AuthenticationClient::DownStreamResume
AuthenticationClient::DownStreamFinish
```

Pause and resume are not reflected to a previous tunnel because `AuthenticationClient` is a chain head and has no
previous data producer. They only update whether new protocol requests may be sent immediately.

### Packet-Line Semantics

`AuthenticationClient` is not a packet tunnel. It does not use packet lines and does not call `lineDestroy()` on any line
except the normal control line that it created itself.

### User Database Performance

- Plaintext-password lookups derive SHA-256 once and resolve through the SHA-256
  hash index with no fallback scan, so hits and misses are average O(1). The
  candidate is then confirmed with an exact plaintext comparison, so a
  hypothetical SHA-256 collision fails closed.
- An image installation uses `usersCopy()` once to create the full baseline.
  A policy event derives the affected credential once and updates just its
  active and baseline rows.

### Node Metadata

Source-backed metadata:

| Property | Value |
| --- | --- |
| node flags | `kNodeFlagChainHead` |
| `can_have_prev` | `false` |
| `can_have_next` | `true` |
| `layer_group` | `kNodeLayer4` |
| `layer_group_prev_node` | `kNodeLayerNone` |
| `layer_group_next_node` | `kNodeLayer4Stream` |
| `required_padding_left` | `0` bytes |

Complete response messages drain before incomplete-input limits are checked, so a delivery may contain several
messages. Incomplete input stays below one maximum wire message (16 MiB plus the 20-byte envelope), with at most
32 MiB allocation charge after compaction. Nested deliveries share a byte allowance of one maximum
wire message plus 2 MiB, including the older unread suffix; fragmented storage is compacted before refusing it.
Empty deliveries are recycled. One extracted message and a compaction destination are bounded parsing scratch;
the current synchronous delivery, account tables and pool caches are outside the retained-input allowance.
