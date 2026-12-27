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
   Send flow events through directional helpers. For other interactions use
   explicitly shared metadata or documented interfaces. Rely on this contract
   when simplifying code. Fix violations at their source. Avoid checks that
   exist solely to accommodate a violation.
3. Upstream goes toward `next`, downstream toward `prev`. Use
   `tunnelNextUpstream*` / `tunnelPrevDownstream*` for neighbors and
   `tunnelUpstream*` / `tunnelDownstream*` for resolved targets. Never invoke
   or capture flow callback fields directly. Transform role never reverses flow.
4. On normal lines send `Init` only upstream and `Est` only downstream. Only
   worker packet lines allow the reverse directions. Initialize per-line
   state in `Init`. Never hide unsafe ordering behind an `initialized` flag.
5. [Dispatch](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#directional-dispatch)
   runs one line at a time per worker. On a normal line each exact slot runs
   one callback at a time. Same-direction forwards to idle slots can nest.
   Calls to self or any active ancestor, older work at the receiver, reversals
   and other lines (even Init) wait until the outer callback returns.
   Workers rotate runnable lines, serving each line's earliest eligible
   event. Never infer cross-line ordering from turns. Never drain inside a
   handler. The current frame protects its slot across ordinary forwards.
   [Rely on dispatcher guarantees](WaterWall-Docs/docs/05-devguides/part5-tunnel-anatomy.mdx#avoiding-redundant-checks-and-state).
   Add tunnel state or callbacks only for distinct obligations.
   Keep one route per stream. Use the helpers without per-send references,
   life checks or manual scheduling. Apply protocol limits at delivery.
   Checked Payload admission transfers ownership even on refusal. A queued
   grant can be canceled before delivery. Protect shared resources independently.
   Outside a protected operation or on another line, retain it if continuing and
   verify survival. Use `lineCanStartWork(line, t)` for slot checks. On an
   [independent wake](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#deadline-admission)
   check admission on each line that still owns work. Validate any resource
   that can detach. [Wait for feedback](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#waiting-for-feedback)
   before decisions that depend on queued replies. After a false `lineCallWithRef*`
   result, touch neither the line nor its destroyed state.
6. On a [normal line](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#managed-close)
   forward ordinary events directly. WW rejects new sends across sealed edges.
   Never start or wait for work toward a finished side. On each tunnel
   register `onLineCleanup` once for owned resources. Use `tunnelCloseFrom(self, line)`
   for local close. Never close a neighbor on its behalf. A finished middle
   protocol may call `tunnelMakeTransparent(self, line)` after its last send
   and return only if the defaults suffice for all queued and future events,
   including datagram routes. The forwarding slot stays attached. Requests on
   another line close independent admission immediately and defer cleanup
   behind earlier submissions. A received Finish can win. It waits for earlier
   input. Submit final output and return, or call `tunnelDeferFinish` and
   keep only required drain work until `tunnelCompleteFinish`. WW propagates
   normal Finish and runs cleanup once. The first close fixes the deadline.
   Call `tunnelFailLine` on loss of required stream bytes. Abort cancels work
   and forces cleanup after the active traversal. The last participant and
   lifetime hold release the creator reference.
7. Only worker packet lines allow `tunnelBypassLine()`. Only
   `tunnelchainDestroy()` releases them. Classify packet Finish as
   fatal, forwarded or intentionally absorbed for the exact role and direction.
8. Forwarding transfers `sbuf_t` ownership. Recycle only locally owned buffers
   through the correct pool. Check actual headroom and advertised
   `required_padding_left` before prepending.
9. Never compare or index worker-owned state with raw `getWID()`. Use line,
   supplied worker, loop or checked current-worker context. Unregistered threads
   post to an explicit event worker and never borrow its pool.
10. Inventory and drain each autonomous owner's normal lines while loops, chains,
    state and pools live. One coordinator handles termination. A shutdown request
    never substitutes for local cleanup.
11. Combine local and received pressure per line and producer direction.
    Neither release clears the other hold. For ordinary backpressure Block
    before Pause. Unblock promptly and prefer draining that input before
    Resume. A private writer must have a wake even for a silent gate.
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
16. Submit valid startup bytes after Init in order as flow control permits.
    A queued Init still needs its prepared state until delivery or cancellation.
    Justify every Est gate and prove Est can arrive without those bytes.
17. [Test fixtures](WaterWall-Docs/docs/05-devguides/part6-build-test-review.mdx#fixture-contracts)
    must respect production preconditions, ownership, scheduling and teardown.
    Fix invalid setup or expectations. Never weaken an invariant or add a runtime
    guard or fallback solely to make a test pass. Preserve deliberate fault
    injection and tests that verify a violated precondition is rejected.
18. **ABI revisions are routine and need no approval.** ABI stability is
    required only on explicit maintainer request. Choose the simplest
    correct layout. Add, remove, reorder or resize fields as needed. Never
    reuse unrelated fields, add indirection or preserve `sizeof` solely to
    avoid a revision. For incompatible changes, bump the relevant revision
    and update affected tests and documentation. See the
    [external-node ABI](WaterWall-Docs/docs/05-devguides/part5-tunnel-anatomy.mdx#external-node-abi).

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
