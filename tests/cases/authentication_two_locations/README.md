# Two-location authentication and live usage

`waterwall.authentication_two_locations` starts three real WaterWall processes
with two event workers apiece, one central account store and one journal per
edge. A Python seller uses only `get-user-changes` on a TCP management stream.
A separate editor supplies policy changes, a list-only reader checks grants
and a local TCP sink counts the exact bytes delivered. No Wave process or
external service is involved.

## Run

From the repository root on Linux, follow the [integration runner rules](../../README.md).
The case always requires the private network namespace, even in host-serial mode.

```bash
cmake --preset linux
cmake --build --preset linux --config Release --target Waterwall WaterwallAccounts -j8
WATERWALL_TEST_KEEP_RUN_DIR=1 ctest --preset linux -V --no-tests=error \
  -R '^waterwall\.authentication_two_locations$'
```

The announced run directory contains `public-examples.json` after success. It
holds the decoded public results, gateway denial, independent transfer ledger
and control counts. Compare `d_sample` and `u_sample` for raw rates and
`d_settled` and `u_settled` for acknowledged balances. Rates and charges
can become visible in either order. Compare `before_removal` and `removal`
for a frozen baseline and the next delta after recreation. Treat the rest
of the directory as private. It contains synthetic credentials, journals
and backup files. The generated examples use
real session-scoped cursors. Acquire new ones on every fresh server.

To exercise the full 1 GB quota example instead of the scaled CI case, run
the following after the build.

```bash
WATERWALL_TEST_KEEP_RUN_DIR=1 bash tests/run_in_network_namespace.sh \
  python3 tests/cases/authentication_two_locations/probe.py \
  build/linux/Release/Waterwall build/linux/Release/WaterwallAccounts --full-quota
```

## What the probe checks

[The driver](probe.py) creates synthetic accounts and a private run directory.
[The process helpers](nodes.py) configure these paths.

```text
SOCKS peer -> TcpListener -> Socks5Server -> UserController -> TcpConnector -> sink
AuthenticationClient -> TcpConnector -> Python relay -> TcpListener -> AuthenticationServer
management reader -> TcpListener -> APIServer
```

The listener owns each accepted normal line. AuthenticationClient owns its
worker-0 control line. Each [relay](relay.py) forwards complete envelopes in
order, gates the first image, counts full images separately from retained
resumes, and can disconnect just that location. A lost ACK is injected only
after a successful reply to a correlated usage request. The relay compares
the next retry to the original small raw body. It can also withhold a whole
attempt after journaling but before the server sees it. The server and
Germany omit the compression settings. A repetitive note on a disabled
account makes the first image compressible and larger than the default
1,024-byte minimum. The relay verifies that Germany receives a Brotli
image and the Netherlands receives a raw image with `compression` set to
`"none"`. The Netherlands restarts with Brotli and `compression-min-bytes`
set to zero. The relay checks the Brotli marker and original length, then
compares the server's acknowledgement with an independent SHA-256 digest
of the withheld raw body.

- Before either image arrives, valid SOCKS5 credentials fail. While both
  images are held, the editor disables Alice and adds a temporary account.
  Successful lookup of that account establishes that the preceding disable
  reached both producers. Remove it and restore Alice. Both locations must
  then authenticate. Disabled, expired and exhausted accounts remain
  present and ineligible.
- [The reader](reader.py) stages each multipart read until its final cursor,
  verifies watermark, total and part order, checks repeat delivery and rejects
  private fields. The probe drops the last byte of a terminal page, edits Alice
  and creates Bob during a baseline, and leaves a second reader past the 30 s
  lease while traffic and normal reads continue. Reader expiry must leave
  producer image counts unchanged.
- While Bob's 251-byte upload acknowledgement is withheld, the probe opens
  another baseline. Only the editor has the
  [`delete-user` grant](../../../tunnels/AuthenticationServer/description.md#delete-user).
  The seller's request and a stale editor token must both fail before a current edit
  succeeds. Deletion closes active and idle streams. Both locations reject
  Bob's old credential. The editor reuses the ID with a new credential. The
  frozen baseline still includes the old balance. The next delta must remove
  the old membership and replace it with a new one. Replaying the original
  attempt leaves only the new buyer's 19-byte download on that account.
- Germany downloads 5,000,000 bytes at multiplier 2 and the Netherlands
  downloads 2,000,000 at multiplier 1. The expected download rate is
  14,000,000 bytes/s over 500 ms. Accepted download increases by 12,000,000
  bytes. Fifteen connections from two source addresses and eight from one
  overlapping address produce 23 connections and three local IP presences.
  The upload check uses 131,072 and 65,537 raw bytes. The next healthy idle
  window must show zero speed with positive occupancy, and closure must
  reduce occupancy to zero.
- A server accounting-clock sample places each loopback burst 65 ms into a
  grid interval. A clock query taking 150 ms or a transfer taking 400 ms
  makes placement inconclusive and fails the case. Counts and rates have
  zero numeric tolerance. The eight-second polling deadline includes
  delivery and commit, separate from measurement. A delayed baseline uses
  its original sample age plus local monotonic elapsed time. The probe keeps
  one open through three intervals.
- Disabling an account closes live streams before the 60 s fallback sweep.
  An idle disconnected location retains cached admission, contributes no
  sample during a second 5 MB German download, and receives three edits on
  reconnect. After a lost ACK, a new measurement must arrive before
  settlement. Reset clears accepted bytes,
  exact replay preserves the reset and a later local charge survives.
- With both control lines down, the 1 MB CI case incurs 700 kB and 800 kB
  of charged download. Each edge stays below its local limit. Reconnection
  accounts all 1.5 MB once and closes both streams. No historic spike may
  appear. Increasing the quota reopens admission. The full-quota invocation
  multiplies these three volumes and the cap by 1,000.
- The driver kills the server after a commit with the response lost and
  separately kills one client with its report withheld. Reopening must
  reproduce exact balances and continue charging.
- An independent status-only grant on Germany observes four successful local
  journal flushes while disconnected. Each measured interval starts before
  sending bytes to the sink and ends at the first response showing the new
  flush and the full local debt. It includes local transfer and polling delay
  (10 ms polling plus request time). The probe kills the offline client before
  submission and checks the central balance after recovery. The observation
  is specific to the tested disk and load. A failed disk leaves the unflushed
  duration unbounded.
- The maintenance tool must
  reject a live store. Stopped edits and a same-ID recreation with fresh
  membership survive startup. Historical restore reproduces the exported
  state with a new lineage.

The namespace case uses ordinary TCP. Keep the separate SOCKS5 splice cases
for kernel-path evidence. Native API tests inject history loss and exhausted
reader capacity. Native live-window tests use controlled
times for multipart and boundary behavior. This case does not measure capacity
or bound unflushed volatile bytes on a failing disk.
