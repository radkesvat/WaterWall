# Parallel audit of callback guards after Finish

Give each agent one numbered plan. The plans cover the first-party nodes under `tunnels/`, their shared implementations, and the PipeTunnel and FlowAffinity implementations in `ww/net/`. Each plan names its exclusive writable paths. All plans can run simultaneously in the same checkout. The maintainer will review and test the combined changes.

| Plan | Nodes and shared code |
| --- | --- |
| [01 · TLS and Reality](01-tls-and-reality.md) | TlsClient, TlsServer, Reality and record shaping |
| [02 · Multiplexers](02-mux.md) | MuxClient, MuxServer and shared MUX code |
| [03 · Paired lines](03-paired-lines.md) | Bridge, PipeTunnel, ConnectionFisher, ConnectionStripe, HalfDuplex and Reverse |
| [04 · HTTP](04-http.md) | HTTP clients, servers, carriers and split streams |
| [05 · Proxies and DNS](05-proxies-and-dns.md) | HTTP proxy, SOCKS5 and DomainResolver |
| [06 · Protocol branches](06-protocol-branches.md) | Trojan, VLESS, VMess and fallback replay |
| [07 · Session transports](07-session-transports.md) | ENet, GNS, KCP, QUIC and RTMP |
| [08 · Socket adapters](08-socket-adapters.md) | TCP and UDP adapters, RawSocket and shared TCP code |
| [09 · Packet lines](09-packet-lines.md) | Packet bridges, devices, transforms, WireGuard and FlowAffinity |
| [10 · Routing and admission](10-routing-and-admission.md) | Routers, authentication, user admission, rate limits and deferred Init |
| [11 · Transforms and generators](11-transforms-and-generators.md) | Stream transforms, keepalive, test traffic and datagram generation |

## What justifies removing a guard

In `tlsclientTunnelUpStreamFinish()`, the only writer of `upstream_finished = true` is the handler itself. Its entry guard can succeed only if the previous node sends upstream Finish twice on the same line during the same close. Remove that silent return. Keep the assignment before the first callout. The wire-side receiver of the final ciphertext can send a **downstream** Finish during the drain. That handler reads the flag to avoid sending Finish back to the source. When TLS destroys its slot it also clears the flag, so the entry guard could never have diagnosed a duplicate arriving after teardown. Plan 01 owns this edit.

Apply that reasoning to both directions and to equivalent guards in wrappers, shared close routines and other callback entries. For example, an entry may drop Payload solely because its own sender supposedly already sent Finish. Verify the actual dispatch path, sender, line and role. A scheduled delivery may run after gate closure, and a call already on the stack may resume after Finish. Both can require a check that looks identical to the redundant entry guard.

Read [AGENTS.md](../../AGENTS.md) and its applicable sources, starting with [callback directions](../../WaterWall-Docs/docs/05-devguides/doc1.mdx#callback-directions), [Finish semantics](../../WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#finish-semantics), [directional close state](../../WaterWall-Docs/docs/05-devguides/part2-lines-and-callbacks.mdx#most-tunnels-need-no-directional-finish-state) and [redundant checks](../../WaterWall-Docs/docs/05-devguides/part5-tunnel-anatomy.mdx#avoiding-redundant-checks-and-state). For packet lines use the [per-handler Finish contract](../../WaterWall-Docs/docs/05-devguides/part4-packet-tunnels.mdx#runtime-finish-on-a-packet-line). For asynchronous close also read [worker and shutdown contracts](../../WaterWall-Docs/docs/05-devguides/part7-shutdown-and-signals.mdx).

## Instructions for each agent

1. Inspect the worktree and scan **every assigned node and shared directory**, including ones whose callbacks pass straight through. Start with `rg -n 'fnFin[UD]|[sS]tream(Fin|Finish)|[Ff]inished|[Cc]los(ed|ing)|[Rr]etir' <assigned-paths>`. Find actual callback registrations, defaults, alias paths, phase switches and indirect close helpers. Follow reads and writes across the repository. The numbered plan gives starting points.
2. For each candidate, identify the line creator, direction, role and state owner. Enumerate *all* writers of the condition, including zeroing, detach, bypass and reassignment. Trace *all* callers that can reach the branch. Ask which event would make it true on entry. Work through the first Finish, any final Payload or control callback, an opposite-side Finish, and the return to each suspended caller. Check internal errors, timers, worker messages and sibling lines wherever they can enter the same code. A shared helper may have legitimate idempotent callers even when a direct callback cannot be repeated.
3. Remove the runtime branch when every valid route to it establishes the precondition. A side-effect-free Debug assertion is appropriate where it identifies a useful caller error. Keep any state assignment or remaining condition that controls reflection, final output, permission, association or ownership. Preserve reference balance, logical-life and association checks after callouts, buffer disposal on reachable paths and exactly-once Finish to initialized open sides. A normal-line owner, a borrower, and a persistent packet line have different teardown obligations. External protocol CLOSE messages and repeated Pause/Resume have their own contracts.
4. If a real caller can generate an invalid duplicate, identify the sender and trigger in the report. Leave a guard in place when removing it would expose that defect or when its necessity depends on an unverified assumption. A plan yielding zero safe removals is a complete result. Each edit must stand on the contracts and code already in place without relying on another agent's pending changes.
5. Edit only assigned **first-party production implementation** files. Leave vendored libraries, documentation, tests, build files and other agents' changes alone. Preserve shared interfaces used outside your paths. Format touched C and headers per AGENTS.md, using changed ranges for legacy files where needed. Review the scoped diff and run `git diff --check -- <assigned-paths>`. **Run no builds, tests, benchmarks or policy suites.** Leave edits in the working tree for the combined review.
6. Report the nodes scanned and each removal with its function and the reason the branch was unreachable. For material retained guards, give the concrete event that makes the condition true. Identify relevant existing test cases or a narrow scenario for the maintainer's later run.
