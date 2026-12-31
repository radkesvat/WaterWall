# AGENTS.md — WaterWall

WaterWall is a chain-based C tunneling runtime. Keep this file below 16 KiB.
The English [developer guide](WaterWall-Docs/docs/05-devguides/start-here.mdx)
holds the engineering contracts for contributors and agents.

## 1. Authority and scope

- Review, diagnose, explain and plan requests are read-only unless the user asks
  for changes. For a fix, implementation, build or review-and-fix, complete the
  in-scope work and run relevant non-destructive validation.
- Inspection, authorized edits, builds, tests and formatting need no further
  approval. Ask before destructive, external or broader actions and about
  unresolved consequential decisions. Preserve unrelated worktree changes.
- In plans, ask focused questions when plausible interpretations materially
  change behavior, scope, contracts or tradeoffs. State low-risk assumptions.
- Tunnel contracts apply to `ww/net/`, `tunnels/` and their callers. Apply them
  to documentation and tooling when describing or exercising that behavior.

### Durable project knowledge

In the same implementation task, update the canonical English guide section for
changed contracts or confirmed reusable knowledge whose omission would mislead.
Read-only tasks propose edits. Check `git -C WaterWall-Docs status --short` before
finishing documentation work.

Find the rule and incoming links first. Correct the authoritative section and
remove conflicting or superseded copies in scope. Place shared invariants in
core chapters, helper behavior in helper references, protocol-specific ownership,
limits and exceptions in subsystem pages, user settings in node references, and
fixture mechanics beside tests. Link to the rule from other pages.

Preserve non-obvious reasoning, failure paths and meaningful exceptions. Give
the rule, why it matters, and useful source or regression-test locations. Verify
affected examples, anchors and links. Keep speculation, one-offs, artifacts and
review history out of contracts. Confirm intent before promoting patterns.
Report conflicting evidence. Version labels, migration notes and compatibility
history require an explicit maintainer request.

Documentation cannot authorize redesign. An explicit contract or lifecycle
redesign includes code, callers, guide and tests. Reserve this file for short
policy rules, critical guardrails and reading routes.

## 2. Mandatory reading

Before substantive work, including reviews, reuse the local `WaterWall-Docs/`
checkout with edits intact. If absent, run
`git clone https://github.com/radkesvat/WaterWall-Docs.git WaterWall-Docs`
from the WaterWall root. On failure, identify unavailable required contracts.

Use the [task index](WaterWall-Docs/docs/05-devguides/start-here.mdx) to find the
required sections. Read the shared contracts and matching subsystem references
for **every** applicable trigger. Follow their requirements, including linked
exceptions, and repeat when scope expands. Unrelated sections are optional.

| Task | Read before working |
| --- | --- |
| Tunnel behavior or line callers | Target, immediate neighbors, `ww/net/{tunnel.h,line.h,chain.c}`, Part 1 runtime model and direction, Part 2 ownership, lifetime, dispatch, Finish and affected events |
| Worker identity, local storage, posting | Worker context and handoff, worker/runtime implementation, Part 7 admission and settlement for messages |
| Shared atomics, CAS, publication, counters | `ww/libc/watomic.h`, [shared atomic state](WaterWall-Docs/docs/05-devguides/runtime/workers.mdx#shared-atomic-state), Part 5 external ABI for shared layouts |
| Framing, padding, pools, buffer ownership | `ww/bufio/{shiftbuffer.h,buffer_pool.h}`, relevant `node.c`, Part 3 ownership, representation and affected helpers |
| Packet lines, layer 3, bridges, devices | `ww/net/packet_tunnel.{h,c}`, Part 4 role, direction and startup, affected device or stack contracts |
| New or restructured tunnel, constructor or metadata | Part 5 workflow, construction and topology, relevant mature examples from Part 1 |
| Protocol work, including HTTP, DNS and authentication | Matching protocol page, related shared contracts and [node settings](WaterWall-Docs/docs/02-noderefs/) |
| API, handlers, accounting or persistence | Applicable API and authentication references, operation and storage owners |
| Configuration, memory or runtime helpers | Matching runtime reference and implementation |
| Timers, shutdown, signals, lifecycle stages, external callback roots | Part 7 stages, admission, drain and affected roots, relevant core implementation and timer references |
| Build, formatting, validation, review or benchmark | Part 6 selection policy and relevant commands, review checklist or specialized validation |

## 3. Critical guardrails

1. Classify each exact line as **owned normal**, **borrowed normal** or **packet**.
   Owning a socket or device does not imply owning its line.
2. Respect [tunnel state isolation](WaterWall-Docs/docs/05-devguides/doc1.mdx#tunnel-state-isolation).
   Never access another tunnel's private `tstate`, `lstate` or resources.
   Use directional helpers for flow, shared metadata or documented interfaces
   otherwise. Fix violations at their source. Avoid checks solely to mask them.
3. Upstream goes toward `next`, downstream toward `prev`. Use
   `tunnelNextUpstream*` / `tunnelPrevDownstream*` for neighbors and
   `tunnelUpstream*` / `tunnelDownstream*` for resolved targets. Never invoke
   or capture flow callback fields directly. Transform role never reverses flow.
4. Normal lines carry upstream Init, downstream Est, Payload and Finish.
   Reverse Init/Est and Pause/Resume events are packet-only. Initialize each
   slot in Init. Never mask unsafe ordering with an `initialized` flag.
5. [Dispatch](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#directional-dispatch)
   runs one line per worker and one callback per normal slot at a time.
   Same-direction forwards to idle slots can nest. Normal self and ancestor
   calls, busy receivers, reversals (except Bridge packet relays) and other
   lines (even Init) wait for outer return. Ready lines rotate. Each serves its earliest
   eligible event. Never infer cross-line order or drain in a handler.
   [Rely on dispatcher guarantees](WaterWall-Docs/docs/05-devguides/part5-tunnel-anatomy.mdx#avoiding-redundant-checks-and-state).
   Add state or hooks only for distinct duties. One logical flow per normal
   line. Decide each hop before forwarding Init. Never retarget between
   Payloads or copy routes per buffer.
   The frame protects its slot across ordinary forwards without per-send
   references, life checks or scheduling. Apply protocol limits at delivery.
   Queued grants can be canceled. Protect shared resources separately.
   If continuing outside a protected call or on another line, retain it
   and check survival.
   Use [protected entry](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#protected-entry)
   for independent wakes. Check linked owners and detachable resources.
   Query slots with `lineCanStartWork(line, t)`.
   [Request protocol progress](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#waiting-for-feedback)
   before relying on queued replies. If `lineCallWithRef*` returns false,
   touch neither line nor state.
6. On [normal lines](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#managed-close)
   forward directly. WW rejects new sends across sealed edges. Never start or wait
   for work toward a finished side. Register `onLineCleanup` once per tunnel
   with resources. Close only your slot with `tunnelCloseFrom(self, line)`.
   After final send and drain, a middle hop may call
   `tunnelMakeTransparent(self, line)` and return only if defaults cover
   queued and future events. It stays attached.
   Cross-line requests bar independent work immediately and queue cleanup
   behind earlier submissions. Received Finish can win. It waits for earlier
   input. Submit final output and return, or `tunnelDeferFinish` and keep only
   required drains until `tunnelCompleteFinish`. Deferred writers use
   `tunnelWriteDrain`. WW forwards Finish and cleans up once. First close
   fixes the deadline. On required stream loss call `tunnelFailLine`.
   Abort cancels work and forces cleanup after traversal. The last participant
   and lifetime hold release the creator reference.
7. Only worker packet lines allow `tunnelBypassLine()`. Only
   `tunnelchainDestroy()` releases them. Read addresses from validated packet
   headers. Classify Finish by role and direction as fatal, forwarded or
   intentionally absorbed.
8. Payload transfers `sbuf_t` even on refusal. WW owns queued input until
   entry or cancellation. Recycle local buffers only, via their pool.
   Check actual headroom and advertised `required_padding_left` before
   prepending. Keep datagrams whole, even empty ones.
9. Never compare or index worker-owned state with raw `getWID()`. Use line,
   supplied worker, loop or checked current-worker context. Unregistered threads
   post to an explicit event worker and never borrow its pool.
10. Inventory and drain each autonomous owner's normal lines while loops, chains,
    state and pools live. One coordinator handles termination. A shutdown request
    never substitutes for local cleanup.
11. [Pressure](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#flow-control-roles-and-admission)
    is per normal slot and direction. WW combines holds through replay.
    Map lines explicitly. Plan independent release. A slow stream must
    leave packet input open for control traffic.
    Check `tunnelProduce` for fresh work, `tunnelWrite` for private output.
    Waiting keeps the cursor. Stopped promises no retry. Recheck in
    `onRetryUpstream` or `onRetryDownstream`. Finish or cancel the sole retry
    per direction before role changes. Check capacity before taking input.
    Arm one-shot notifications on the owner slot. Recheck associations in
    `onProtocolProgress`.
12. Check nullable constructors before assigning callbacks or accessing state.
    Close external callback admission and quiesce before reclaiming reachable state.
    A terminal WIO stops I/O immediately. Its [terminal callback](WaterWall-Docs/docs/05-devguides/runtime/event-dispatch.mdx#wio-lifetime)
    can retire the calling slot inline. Return on `kWioWriteTerminal` without
    touching the slot. Never access a WIO after terminal close. Use
    `wioCloseAfterDrain()` for accepted TCP output that must flush first.
13. Line scheduling transfers any buffer on every result. With a cancellation
    callback, exactly one of task or cancellation runs. Cancellation may run
    synchronously, on a foreign or teardown thread, or after logical death.
    It only notifies. Owner-only access requires independent proof of context.
14. Use Debug assertions for programmer preconditions. Critical runtime
    invariants require `LOGF` and `abortProgramNow()`. Keep checks for external
    input, expected failure, valid nulls and callback-driven changes. Reserve
    `LIKELY`/`UNLIKELY` for meaningful expectations.
15. Memory-manager OOM is fatal. Never attempt recovery or orderly shutdown.
    Preserve geometry, budget, fixed-resource and I/O refusals.
16. Submit valid startup bytes in order after Init as flow control permits.
    New hops inherit pressure at attachment. Keep negotiation reads open
    for progress. Retain prepared Init state until delivery or cancellation.
    Justify Est gates and prove Est can arrive without those bytes.
17. [Test fixtures](WaterWall-Docs/docs/05-devguides/part6-build-test-review.mdx#fixture-contracts)
    must respect production preconditions, ownership, scheduling and teardown.
    Fix invalid setup or expectations. Never weaken an invariant or add a runtime
    guard or fallback solely to make a test pass. Preserve deliberate fault
    injection and tests that verify a violated precondition is rejected.
18. **ABI revisions need no approval.** Preserve compatibility only on
    explicit maintainer request. Choose the simplest correct layout.
    Never repurpose unrelated fields, add indirection or preserve `sizeof`
    solely to avoid a bump. For incompatible changes update the
    [ABI](WaterWall-Docs/docs/05-devguides/part5-tunnel-anatomy.mdx#external-node-abi)
    revision, tests and docs.

## 4. Implementation

1. Inspect both scope and worktree, relevant diff and history, callers and
   callees. Search with `rg` or `rg --files` first.
2. Trace behavior and failure paths. Draw tunnel flow, mark callback direction
   and transformation ownership, and locate each actual `lineCreateForTunnel()`,
   `lineCreate()` or `lineCreateForWorker()` call. Check mature examples against
   contracts and callers.
3. Make the smallest complete root-cause fix. Avoid unrelated cleanup,
   speculative abstractions and duplication of unsafe logic.
4. Follow [Part 6's regression policy](WaterWall-Docs/docs/05-devguides/part6-build-test-review.mdx#regression-policy).
   Name the failure existing coverage would miss. Prefer extending the closest
   fixture. Test diagnostics only for an observable obligation. Show failure
   before the fix when practical.
5. Format, validate and review the final diff for scope, ownership and cleanup.

## 5. Reviews

- Use the request, accepted criteria, clarifications, applicable contracts,
  tests and required compatibility/security behavior as the baseline. Apply
  Part 6 and every relevant §3 guardrail. Search broadly across dependencies
  and failure paths. Checklists, patterns, comments and tests are evidence.
- Report all known blockers together, with severity, file and line, trigger,
  impact, violated requirement or evidenced defect, safe correction and finite
  acceptance conditions. Separate optional, speculative and out-of-scope
  findings. Do not silently expand the task.
- Follow-ups verify requested fixes and delta regressions. Reopen settled
  decisions only on new material evidence. Keep the blocker list finite.
- End with **accepted**, **accepted with optional follow-ups**, **changes
  required** or **inconclusive**. Name remaining blockers or missing evidence
  and material validation limits. An inconclusive result authorizes no
  recursive proof work.

## 6. Formatting and validation

Use CMake presets and project scripts. Keep production `linux` separate from
`linux-gcc-x64` and native unit trees. Follow
[Part 6](WaterWall-Docs/docs/05-devguides/part6-build-test-review.mdx).

- Format and verify every modified C/header with portable `clang-format` and
  the project style. Format new files fully and limit legacy changes to
  changed ranges where necessary. Report missing tools and unverified work.
- Run all focused tests covering the change, affected callers and relevant
  failures. Select native cases together. Exercise Debug for assertions,
  Release for optimized or `NDEBUG` behavior, both when both paths matter.
  For prose check the diff, changed links and command examples.
- Stop once coverage passes. Leave full suites to CI unless requested or a
  concrete risk spans the suite and focused cases cannot cover it. Use
  repetition, sanitizers or broader tests for concurrency, nondeterminism
  and security-sensitive changes. Run relevant source policies once per
  revision. Speed and stress workloads are opt-in.
- Deterministic integrations use the namespace harness and loopback only.
  Avoid public DNS and dependencies on host port availability.
- Use `build/linux/compile_commands.json` for syntax diagnostics. Required
  link/runtime evidence still applies. Report crashes, timeouts, missing
  privileges or broken environments as inconclusive and state what remains.

## 7. Optional optimization

Before benchmarking an optional candidate or reviewing its evidence, read the
[optimization policy](WaterWall-Docs/docs/05-devguides/validation/optimization.mdx).
Freeze the workload and gates first. Record **keep**, **revert/defer** or
**inconclusive on this host**. Default to the simpler baseline without a proven
gain. Limit incidental harness repair to one bounded pass after the first
end-to-end attempt. Avoid recursive validation and unrelated infrastructure
work. Explicitly requested infrastructure tasks and ordinary product reviews
keep their own scope.
