#!/usr/bin/env python3
"""Keep tunnel flow and retirement on the public dispatch helpers.

Scan tunnel C sources and headers for callback-field reads, direct dispatch,
neighbor pointers used as senders and access to private dispatch slots.
The lexical scanner ignores comments and literals. CTest runs this check
as waterwall.tunnel_callback_dispatch_policy.
"""

import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "support" / "python"))
from wwtest.source_policy import line_of, mask_source


CALLBACK_NAME = r"fn(?:Init|Est|Payload|Finish|Pause|Resume)[UD]|onLineCleanup"
DISPATCH_NAME = (
    r"tunnelDispatchFlow|tunnelSetPayloadBlocked|lineRegisterParticipant|lineCheckout|slot_storage|"
    r"lineSlotPhase|lineSlotExtraOffset|lineStateOffset|kLineSlot(?:Fresh|Active|Retiring|Deferred|Transparent|Retired)|"
    r"line_slot_extra_[st]|slotExtra(?:Address)?|ensureSlotExtra|releaseSlotExtra"
)
DISPATCH_MEMBER = (
    r"participant_count|slot_count|backlog_count|pending_init|default_budget|blocked_inputs|"
    r"runnable_event_count|ready_receivers|feedback_waiters|close_item|dispatch_link|dispatch_queue"
)
SENDER_HELPER = (
    r"tunnel(?:NextUpstream|PrevDownstream)(?:Init|Est|Payload|Finish|Pause|Resume|Pressure)|"
    r"tunnelSubmitPayload|tunnelSelectUpstreamInit"
)
CANDIDATE = re.compile(rf"\b(?:{CALLBACK_NAME}|{DISPATCH_NAME}|{DISPATCH_MEMBER}|{SENDER_HELPER})\b")
CALLBACK_FIELD = re.compile(rf"(?:->|\.)\s*({CALLBACK_NAME})\b")
CORE_DISPATCH = re.compile(rf"\b({DISPATCH_NAME})\b|(?:->|\.)\s*({DISPATCH_MEMBER})\b")
HANDLER_ASSIGNMENT = re.compile(r"\s*=(?!=)")
# Only the first argument of these helpers names the sender. Resolved targets
# and documented owner handles can legitimately differ from the active slot.
NEIGHBOR_SENDER = re.compile(
    rf"\b({SENDER_HELPER})\s*\(\s*\(*\s*\w+(?:\s*(?:->|\.)\s*\w+)*"
    r"\s*(?:->|\.)\s*(?:prev|next)\s*\)*\s*,"
)


def violations(source: str):
    # Filter by name alone. Comments can separate a member from its operator.
    if not CANDIDATE.search(source):
        return
    masked = mask_source(source)
    for match in CALLBACK_FIELD.finditer(masked):
        if not HANDLER_ASSIGNMENT.match(masked, match.end()):
            yield line_of(masked, match.start()), match.group(1)
    for match in CORE_DISPATCH.finditer(masked):
        yield line_of(masked, match.start(match.lastindex)), match.group(match.lastindex)
    for match in NEIGHBOR_SENDER.finditer(masked):
        yield line_of(masked, match.start()), match.group(1)


def check_examples():
    # Packet bypass and unpublished rollback are both legal. Each line
    # owns its dispatch slots even when two lines use the same path.
    examples = [
        ("self->fnInitU = receive;\nself->fnFinishD = finish;", []),
        ("self->onLineCleanup = cleanup;", []),
        ("self->onLineCleanup(t, line, why);", [(1, "onLineCleanup")]),
        ("tunnelDeferFinish(t, line); tunnelCompleteFinish(t, line);", []),
        ("line->close_item = NULL;", [(1, "close_item")]),
        ("list_empty(&line->ready_receivers);", [(1, "ready_receivers")]),
        ("list_empty(&line->feedback_waiters);", [(1, "feedback_waiters")]),
        ("list_del(&l->dispatch_link); l->dispatch_queue = NULL;", [(1, "dispatch_link"), (1, "dispatch_queue")]),
        ("tunnelBypassLine(t, packet); lineReleaseUnregistered(unpublished);", []),
        ("lineRegisterCreator(l, t); lineTunnelIsAttached(l, t);", []),
        ("lineGetState(l, t); lineHasParticipants(l); tunnelIsEnabledForLine(t, l);", []),
        ("size_t slot_count = 2;", []),
        ("line-> /* private */ slot_count = 0;", [(1, "slot_count")]),
        ("lineCheckout(0, pools, 0, count);", [(1, "lineCheckout")]),
        ('log("tunnelDispatchFlow"); /* l->slot_storage */ // t->fnEstU', []),
        ("send(t->fnPayloadD);", [(1, "fnPayloadD")]),
        ("if (t.fnFinishU == NULL) return;", [(1, "fnFinishU")]),
        ("tunnelNextUpstreamPayload(t, l, buf); tunnelBlockDownstreamPayload(t, l);", []),
        ("tunnelNextUpstreamPayload(t->prev, l, buf);", [(1, "tunnelNextUpstreamPayload")]),
        ("tunnelPrevDownstreamPressure(\n self-> /* neighbor */ next, l, true);",
         [(1, "tunnelPrevDownstreamPressure")]),
        ("tunnelSubmitPayload((ls->t->prev), l, true, buf, NULL, NULL);", [(1, "tunnelSubmitPayload")]),
        ("tunnelSelectUpstreamInit(t->next, l, entry);", [(1, "tunnelSelectUpstreamInit")]),
        ("tunnelUpstreamPayload(t, l, buf); tunnelSelectUpstreamInit(t, l, peer->prev);", []),
        ("tunnelPrevDownstreamPayload(ls->download_tunnel, ls->download_line, buf);", []),
        ('log("tunnelSubmitPayload(t->prev, l, ...)"); /* tunnelNextUpstreamInit(t->next, l); */', []),
        ("tunnelDispatchFlow(next, l, kind, true, buf, t);", [(1, "tunnelDispatchFlow")]),
        ("save(tunnelSetPayloadBlocked);", [(1, "tunnelSetPayloadBlocked")]),
        ("memoryCopy(dst->slot_storage,\n src->slot_storage, n);",
         [(1, "slot_storage"), (2, "slot_storage")]),
        ("l->participant_count++;", [(1, "participant_count")]),
        ("line->\n slot_count = 0;", [(2, "slot_count")]),
        ("line.backlog_count = 0; line.default_budget = NULL;", [(1, "backlog_count"), (1, "default_budget")]),
        ("lineSlotPhase(l, t) == kLineSlotActive;", [(1, "lineSlotPhase"), (1, "kLineSlotActive")]),
        ("lineSlotExtraOffset(n); lineStateOffset(n);", [(1, "lineSlotExtraOffset"), (1, "lineStateOffset")]),
        ("line_slot_extra_t *x = slotExtra(l, t);", [(1, "line_slot_extra_t"), (1, "slotExtra")]),
        ("*slotExtraAddress(l, t) = NULL;", [(1, "slotExtraAddress")]),
        ("ensureSlotExtra(l, t);", [(1, "ensureSlotExtra")]),
    ]
    for source, expected in examples:
        found = list(violations(source))
        if found != expected:
            yield f"Policy example {source!r} gave {found!r}, expected {expected!r}"


def main() -> int:
    failures = list(check_examples())
    for path in sorted((ROOT / "tunnels").rglob("*")):
        if path.suffix not in {".c", ".h"} or not path.is_file():
            continue
        source = path.read_text(encoding="utf-8")
        for line, field in violations(source):
            if re.fullmatch(SENDER_HELPER, field):
                failures.append(
                    f"{path.relative_to(ROOT)}:{line}: {field} uses a neighbor as the sender. "
                    "Pass the tunnel that owns the send."
                )
                continue
            failures.append(
                f"{path.relative_to(ROOT)}:{line}: forbidden access to {field}. "
                "use the public directional or line lifecycle helpers"
            )
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("Tunnel flow callbacks and line participation use dispatch helpers.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
