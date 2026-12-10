# AGENTS.md — WaterWall

Policy for WaterWall, a modular chain-based C tunneling runtime. Keep below 16 KiB.
See `WaterWall-Docs/docs/05-devguides/` for contracts and examples.

## 1. Task Authority, Scope, And Evidence

### What a request authorizes

- For **review, diagnose, explain, or plan** requests, inspect relevant code,
  history, tests, and documentation and report without changing files unless asked.
- For **fix, change, build, implement, or review-and-fix** requests, make the
  requested in-scope changes and run relevant non-destructive validation. Do not
  stop at a plan when a safe, complete in-scope fix is available.
- Read-only investigation and in-scope edits/builds/tests/formatting need no
  confirmation. Ask only about unresolved consequential decisions or destructive,
  external, or broader actions. Explicit requests carry maintainer authorization;
  seek no duplicate approval.
- In plans, interview the developer when vague points have plausible interpretations
  that materially alter behavior, scope, contracts, or tradeoffs. Ask focused
  questions; recommendations are advice, not decisions. Assume only low-impact or
  readily reversible details, and state them.
- Preserve unrelated dirty-worktree changes; never discard, overwrite, or reformat
  them.

### Tunnel contract scope

Tunnel contracts cover `ww/net/`, `tunnels/`, and their callers. Unrelated docs,
builds, packaging, scripts, and tooling use relevant repository-wide rules.

### Durable project knowledge

In the same implementation task, update the canonical guide section for in-scope
contract changes or confirmed reusable knowledge whose omission would mislead.
Check `git -C WaterWall-Docs status --short` before finishing such work.
Read-only tasks propose edits. Implementers may report unrelated findings.

Keep speculation, pending ideas, review history, artifacts, and one-offs out of
contracts. Confirm intent before promoting patterns. Report unclear or conflicting
evidence. Version labels, migration notes, and backward-compatibility commentary
require an explicit maintainer request.

Docs cannot authorize redesign. Explicit contract/lifecycle redesign updates code,
callers, guide, and tests. Limit `AGENTS.md` edits to short rules or links for
authorized changes to always-on policy, catastrophic guardrails, or routing.

## 2. Repository Map And Mandatory Reading

Before substantive work (reviews included), reuse the `WaterWall-Docs/` checkout with local edits intact.
If absent, run `git clone https://github.com/radkesvat/WaterWall-Docs.git WaterWall-Docs`
from the WaterWall root. On failure, name the unavailable required contracts.

`ww/net/`, `ww/bufio/`, and `tunnels/` hold networking, buffers, and nodes.
`tests/` holds native/integration tests. Presets use `CMakePresets.json` and
`ww/cmake/preset/`. Node settings use `WaterWall-Docs/docs/02-noderefs/`.

Read applicable [reference contracts](WaterWall-Docs/docs/05-devguides/reference/).
Guide `must`/`never` rules apply.

| Trigger | Required sources |
| --- | --- |
| Behavior in `tunnels/`, `ww/net/`, or tunnel/line callers | Target, immediate neighbors, `ww/net/tunnel.h`, `ww/net/line.h`, `ww/net/chain.c`, [Part 1](WaterWall-Docs/docs/05-devguides/doc1.mdx), and [Part 2](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx) |
| Worker identity/WID, worker-local storage, or cross-thread posting | [Part 1](WaterWall-Docs/docs/05-devguides/doc1.mdx), “Choosing a Worker-Context Helper,” and the worker/runtime implementation |
| Shared atomics, compare/exchange, publication flags, or cross-thread counters | [watomic.h](ww/libc/watomic.h) and [Shared atomic state](WaterWall-Docs/docs/05-devguides/doc1.mdx#shared-atomic-state). For fields shared with external nodes, see [External-node ABI](WaterWall-Docs/docs/05-devguides/part5-tunnel-anatomy.mdx#external-node-abi). |
| Framing, prepend, padding, buffer pools, or buffer ownership | `ww/bufio/shiftbuffer.h`, `ww/bufio/buffer_pool.h`, relevant `node.c`, and [Part 3](WaterWall-Docs/docs/05-devguides/part3-buffers-and-padding.mdx) |
| Layer-3 nodes, packet lines, or packet/stream bridges | `ww/net/packet_tunnel.{h,c}` and [Part 4](WaterWall-Docs/docs/05-devguides/part4-packet-tunnels.mdx) |
| New/structurally changed tunnel, constructor, node metadata, or HTTP tunnel | [Part 5](WaterWall-Docs/docs/05-devguides/part5-tunnel-anatomy.mdx) |
| Build, formatting, tests, code review, benchmark, or validation infrastructure | [Part 6](WaterWall-Docs/docs/05-devguides/part6-build-test-review.mdx) |
| Shutdown, signals, lifecycle-v2, worker messages, quiescence/drain, or external callback roots | [Part 7](WaterWall-Docs/docs/05-devguides/part7-shutdown-and-signals.mdx) and relevant core implementation |

Docs and unrelated tooling read networking contracts when describing or exercising them.
For new or restructured tunnels, compare mature examples from Part 1 when practical.

## 3. Always-On WaterWall Safety Kernel

These guardrails do not replace the mandatory guide reading:

1. Classify each exact line as **owned normal**, **borrowed normal**, or **packet**.
   Owning an OS resource does not imply owning its `line_t`.
2. Upstream means toward `next` and uses `tunnelNextUpStream*`; downstream means
   toward `prev` and uses `tunnelPrevDownStream*`. Transform role never reverses
   callback direction.
3. Initialize per-line state in `Init`. Do not add an `initialized` flag to conceal
   unsafe ordering.
4. Inter-tunnel `Init`, `Payload`, `Est`, `Pause`, and `Resume` may destroy the line
   before returning. If work continues, hold a temporary line reference across
   the call and re-check `lineIsAlive()`; a reference preserves allocation memory,
   not logical life. After a failed `lineCallWithRef()`, touch neither the line
   nor its destroyed state.
5. Never reflect `Finish` or callbacks. Borrowers settle owed owner-facing
   normal-line Finish before returning; only the creator destroys that line.
   Owner close returns logically dead. Future waits require independent lifetimes;
   owner-originated unwinding and sibling exceptions are in Part 2. Shutdown requests
   never substitute for local close.
6. Never call `lineDestroy()` on a packet line; only `tunnelchainDestroy()` releases
   it. Read Part 4 before deciding whether packet-line `Finish` is fatal, forwarded,
   or intentionally absorbed.
7. Forwarding transfers `sbuf_t` ownership. Recycle only buffers still locally
   owned, use the line's pool, and prepend only within advertised
   `required_padding_left` after checking capacity.
8. Never compare or index worker-owned state with raw `getWID()`. Use line, supplied
   worker, event-loop, or checked current-worker context; unregistered threads queue
   work to an explicit event worker and never borrow its local pool.
9. Every autonomous normal-line owner must inventory and drain its lines while the
   required loops, chains, tunnel state, and pools remain alive. Termination has one
   coordinator; a shutdown request is not cleanup.
10. [Flow](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#flow-control-roles-and-admission):
    combine local/received holds per line/direction; neither Resume releases the other.
11. Tunnel constructors may return `NULL`; check before assigning callbacks or
    accessing state. External callback roots must close admission and quiesce before
    their reachable state is reclaimed.
12. Line scheduling transfers any buffer on every result. A non-null cancellation
    callback is task-XOR-cancel and may run synchronously, on a foreign or teardown
    thread, or with the line logically dead. Treat cancellation as notification only;
    never access owner-only state without an independent context proof.
13. Callers own preconditions; use Debug `assert()`, not silent error returns, for
    programmer errors. Critical runtime invariants require `LOGF` and
    `abortProgramNow()`. Keep checks for expected failure, external input, valid nulls
    and callback-driven changes. See Parts 5 and 7. Reserve `LIKELY`/`UNLIKELY`
    for meaningful branch expectations.
14. Memory-manager OOM is fatal; never add recovery or orderly shutdown.
    Preserve geometry, budget, fixed-resource and I/O refusals. See
    [Part 5](WaterWall-Docs/docs/05-devguides/part5-tunnel-anatomy.mdx#heap-allocation-failure).
15. [Send startup bytes](WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#startup-without-est)
    after live next `Init` as flow control permits. Justify each `Est` gate and
    verify the event can arrive without the held bytes.

## 4. Implementation Workflow

1. Before substantive work, classify the task and load every §2 source matching its
   scope; repeat when scope expands.
2. Inspect the scope, worktree, relevant diff/history, and nearby callers/callees;
   search with `rg`/`rg --files` first.
3. Trace behavior and error paths. For tunnel work, draw chain flow, mark callback
   direction and transformation ownership, and find the actual `lineCreate()` or
   `lineCreateForWorker()` site to classify every line as **owned normal**,
   **borrowed normal**, or **packet**.
4. Check mature implementations against contracts and callers; repeated patterns
   may repeat bugs.
5. Implement the smallest **complete root-cause fix**. Do not preserve known defects,
   duplicate unsafe logic, or patch symptoms merely to shrink the diff. Avoid
   unrelated cleanup and speculative abstractions.
6. For a reproducible bug, normally add or update a focused regression test that
   fails before the fix and passes after. Skip it when existing coverage proves the
   behavior, reproduction is impractical, or it adds little protection; say why.
7. Format every modified C/header with `clang-format`, then validate for its risk and
   blast radius.
8. Review the final diff for accidental changes, ownership errors, missing cleanup,
   and whether validation exercises the changed behavior.

## 5. Code Review Rules

- The checklist guides **defect discovery**; it does not expand accepted requirements
  or make optional work blocking. Inspect changed behavior, dependencies, and error
  paths for undefined behavior, bounds/integer errors, races, leaks, DoS, security,
  invalid configuration, compatibility, portability, and build/test defects.
- The stable baseline is the request and criteria, accepted plan and clarifications,
  applicable contracts/tests, and required compatibility/security behavior. Search
  broadly for defects; never invent later success criteria.
- A **blocker** cites its file/line, concrete trigger and impact, and the violated
  baseline or evidenced bug, regression, vulnerability, or material risk. Patterns,
  tests, policy checks, and comments are evidence, not proof; categories never
  suppress real defects.
- Report all known blockers together with severity, a safe correction, and finite
  acceptance conditions. Separate optional, stylistic, speculative, unmeasured,
  and out-of-scope findings; do not extend scope without authorization.
- Accepted decisions and resolved blockers stay closed unless new evidence
  contradicts the earlier conclusion; preference or reinterpretation is insufficient.
- Follow-ups verify requested fixes and delta regressions, not restart design review.
  Keep a finite, shrinking blocker list; reopening one requires new material evidence.
- End each review with **accepted**, **accepted with optional follow-ups**, **changes
  required**, or **inconclusive**. `changes required` gives remaining blockers
  and finite acceptance conditions. `inconclusive` names the exact missing evidence
  and authorizes no recursive proof work. When no evidenced blocker remains, say:
  **“The implementation satisfies the required contract. No further blocking changes
  are necessary.”** Optional ideas stay separate and do not extend the loop without
  explicit authorization.
- For tunnel-related changes, verify every applicable §3 rule.

## 6. Build, Format, Test, And Validate

Use CMake presets and project scripts. Prefer the `linux` production tree and
keep it separate from `linux-gcc-x64`. Part 6 documents targets and lanes.

### Required C formatting

Invoke portable `clang-format`; each environment must map that name to its installed
project-compatible formatter. Do not pin a distribution-specific executable name.

```bash
clang-format -i --style=file path/to/changed_file.c
clang-format --dry-run -Werror --style=file path/to/changed_file.c
```

- Format every modified C/header file; new files must be fully conformant. Do not
  reformat unrelated legacy code. For a nonconformant legacy file, format and verify
  changed ranges with `--lines=<start>:<end>`.
- If the tool is unavailable, report it and any formatting left unverified.

### Validation policy

- Run all focused tests that exercise the changed behavior, affected callers
  and relevant failure paths. The change determines how many tests to select.
  Stop once that coverage passes. For prose, inspect the diff and verify
  changed links or command examples.
- Add focused regression coverage for new behavior, changed contracts and
  meaningful edge cases when existing tests leave them uncovered.
- For native units, select the relevant CTest cases together. The runner builds
  their targets. Use Debug for assertions and Release for optimized or `NDEBUG`
  paths. Exercise both when the change affects both paths.
- Leave routine full suites to CI. Run a whole lane or unit suite locally only on
  explicit request or when a concrete risk spans its cases and a focused selection
  cannot cover it. For shared code, trace affected callers to select those cases.
  See [Part 6](WaterWall-Docs/docs/05-devguides/part6-build-test-review.mdx#choosing-validation-and-regression-coverage).
- Speed and stress lanes are opt-in for their workloads. Run relevant source-only
  policy checks once per source revision.
- Deterministic integration cases use the namespace harness and loopback only, never
  public DNS or host-network port availability.
- For syntax diagnostics, reuse `build/linux/compile_commands.json`; syntax-only
  review never replaces required link/runtime validation. Compiler crashes, timeouts,
  missing privilege, or broken environments are **inconclusive**, not passed. Report
  exactly what remains unverified.
- Keep validation finite, but use repetition, sanitizers, stress, or broader tests
  for nondeterministic, concurrent, or security-sensitive failure modes.

## 7. Optional Optimization And Evidence Work

This section applies only to an in-scope optimization candidate or its evidence. It
does not limit ordinary product review or an explicitly requested infrastructure task.

- Before measuring, freeze the workload, metrics, thresholds, sample/order count,
  host requirements, and candidate boundaries.
- Give every candidate a terminal **keep**, **revert/defer**, or **inconclusive on
  this host** disposition. Regression, failure to earn the declared gain, or
  inconclusive evidence defaults production to the simpler baseline.
- A host unable to run the frozen workload reliably is non-decision-capable. Record
  that; do not retune after results, retry until favorable, weaken gates, or create
  alternate harness identities to force a decision.
- Allow one bounded incidental harness-repair pass after the first end-to-end
  attempt. More infrastructure work requires explicit separate scope.
- Report support-tool defects. They block only when they can skip relevant behavior,
  create false results, corrupt a metric, or change the decision; otherwise label
  them non-blocking rather than expanding the task.
- Do not create proofs of proofs: verifier replay, validator self-validation,
  test-of-test systems, broad provenance/identity attestation, or product hooks only
  to authenticate optional evidence. Direct checks may prove narrow invariants;
  timing, concurrency, and nondeterminism may need repeated or independent evidence.
- Prefer existing tests and small fixtures. If new evidence machinery materially
  exceeds the product change or adds a framework, stop unless explicitly authorized.
  Keep bulky generated artifacts outside source history unless requested.
- Apply §6 to the final retained production changes once, then stop reviewing
  incidental acceptance machinery.
