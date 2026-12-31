# ReverseClient and ReverseServer coverage

## Native tests

Run the reverse cases in both `linux-unit-debug` and `linux-unit-release`.
The [native registrations](../../../cmake/native/reverse.cmake) list the
targets and platform guards.

- [`waterwall.reverseclient_owner_drain_unit`](reverseclient_owner_drain_test.c)
  checks the per-worker target, the limit of four simultaneous opens, staggered
  deadlines and a single delayed retry. A worker observer after four
  reservations sees one rejected Init still waiting for its Finish.
  Healthy connects can fill all four places before any remote Est.
  On Linux, `testWakeRefusal` refuses the worker wake for both the initial
  refill and an open that has already reserved a slot. Each failure must
  request shutdown and leave no reservation, line or retry. A fork before
  worker startup gives each case its own shutdown controller. Normal
  admission closure and cancellation must leave shutdown status unchanged.
  Each worker quiesces its local idle
  table and drains its pairs before destroying the table. A transport hold
  during Init postpones the handshake until the consumer is ready.
  Nonempty input before the handshake closes the link. The destination
  inherits the transport’s current hold when it opens. Activation
  can precede Est. Late and repeated Est must leave active accounting
  unchanged.

  The same client fixture feeds split, invalid and incomplete prefixes,
  including pipe-backed padding with an untouched application tail.
  `testFragmentedActivation` checks that WW retains only a partial length
  across empty inputs. `testActivationEOF` closes the transport at each byte
  before the end of a seven-byte activation. Each truncation must fail the
  line before the local destination opens. The initial body and later input
  share 2 MiB of logical bytes and 8 MiB of queue charge.
  During activation, ReverseClient also counts all later nonempty buffers it
  receives, up to 2 MiB and 1,024 deliveries across replay turns. Check FIFO
  and cleanup on nested Payload or Finish, repeated holds and releases, and
  refusal of oversized initial input.
- [`waterwall.reverseserver_matching_unit`](reverseserver_matching_test.c)
  uses three workers and the real PipeTunnel. `testBufferedMigration` moves
  a spare with just over 1 MiB and then a full 2 MiB of waiting data from
  worker 0 to worker 1. The rebuilt handshake and data span two or three
  handoffs. A short suffix must release the larger allocation. Each case checks
  one activation, every application byte in order, a later read and cleanup
  on both workers.
  Two silent users on worker 2 must
  activate both spares on workers 0 and 1 without further traffic. In the
  opposite arrival order, two spares compete for one user. The remaining spare
  must still be able to serve a user on another worker. A local spare arriving
  during a transfer must leave the reserved demand for the incoming link and
  stay available for another worker. The source publishes each open after
  its handshake reaches the server. Worker 0 stays idle while the owning
  workers compete for demand. The last case closes the first spare
  while its request is in the queue. The waiting user must still activate
  the spare on the other worker. `awaitCleanup()` waits until only the
  observed lines are checked out. An acquire load of each reference count
  must show only the observer before worker 0 checks logical death.
- [`waterwall.reverseserver_splice_unit`](reverseserver_splice_test.c)
  covers handshake fragmentation, rejection and EOF after a compared
  fragment has left the cursor, selection of the oldest user
  and newest spare, silent users, strict validation of activation sizes and
  reentrant callbacks. The activation prefix alone crosses an advisory hold. Retained
  application bytes wait for a writable consumer and keep FIFO order through close. Waiting
  and startup input use ordinary storage, while paired forwarding preserves
  buffer identity. Cases exercise both the per-half byte and queue-charge
  limits. Empty application input consumes no queue entries.
  `testWithdrawnUser` submits the spare handshake while the first user's
  close is in flight, directly and through a relay. The captured byte
  identifies which user received the activation. It also checks a relay
  flushing during Finish and the second user closing before the retry.
  `testTransferDuringUserClose` models the reservation just after companion
  Init and checks both matching and worker Stop with a local spare present.
  `testCanceledTransfers` distinguishes a companion that received Init
  from a claim canceled before Init delivery.
- [`waterwall.reverseserver_large_wait_unit`](reverseserver_large_wait_test.c)
  checks the inclusive 2 MiB limit across pool sizes, failure above the limit
  and direct forwarding of larger ready payloads.

For changes to PipeTunnel, include `waterwall.worker_context_helpers_unit`
for splice transfer and cancellation. The node-layer units check the
wrapper's capability flags and disabled, unsupported and blocked chains.

## Linux namespace integrations

The [integration registrations](../../../cmake/integration/reverse.cmake)
run both socket fixtures with one and two workers, each with splice on and
off. Use the namespace harness and loopback.

- [`waterwall.reverseserver_workers_{1,2}_splice_{true,false}`](../../../reverseserver_splice_integration.py)
  checks both arrival orders, waiting peers that disconnect while paused and a
  FIN behind unread user data. The user bytes must follow activation and
  precede EOF. Consecutive accepts with two workers exercise migration. The
  fixture checks bidirectional bytes, pipe-to-socket transfers when enabled, no
  successful splice calls when disabled, and shutdown with unread data on a
  paused unpaired source.
- [`waterwall.reverse_activation_workers_{1,2}_splice_{true,false}`](../../../reverse_activation_integration.py)
  runs both nodes and a greeting server. One worker rotates a single spare on a
  shortened deadline and checks that its predecessor leaves CLOSE_WAIT. Two
  workers use default pool settings and must establish eight spares. Users
  receive the destination banner before sending, then exchange exact bulk data.
  A custom activation range is configured only on the server.

## Spare deadline cost

Keep the worker-local table. A Linux Release comparison using the
[idle table fixture](../../net/idle_table_contract_test.c) held four live
deadlines on one pinned worker and timed 4,096 remove-and-replace operations
per sample with the thread CPU clock. Six pairs alternated shared-first and
local-first. Median CPU time per replacement fell from 38.9 ns to 26.2 ns
(32.6%), with six local wins. The decision required a 15% reduction and
five wins. This comparison excludes network I/O, expiry and table teardown.
