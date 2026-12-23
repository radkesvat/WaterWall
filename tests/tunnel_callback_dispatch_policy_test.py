#!/usr/bin/env python3
"""Keep tunnel flow and retirement on the public dispatch helpers.

Scan tunnel C sources and headers for callback-field reads, direct dispatch
and access to private dispatch slots. Only node handlers may be assigned.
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


CALLBACK_NAME = r"fn(?:Init|Est|Payload|Finish|Pause|Resume)[UD]"
DISPATCH_NAME = (
    r"tunnelBindHostCallbacks|lineRegisterParticipant|lineCheckout|slot_storage|"
    r"lineSlotPhase|lineSlotExtraOffset|lineStateOffset|kLineSlot(?:Fresh|Active|Retiring|Transparent|Retired)|"
    r"line_slot_extra_[st]|slotExtra(?:Address)?|ensureSlotExtra|releaseSlotExtra|"
    r"fn(?:DispatchFlow|CloseFrom|MakeTransparent|BypassPacket|NeighborAttached|SetPayloadBlocked)"
)
DISPATCH_MEMBER = r"participant_count|slot_count|backlog_count|payload_budgets"
CANDIDATE = re.compile(rf"\b(?:{CALLBACK_NAME}|{DISPATCH_NAME}|{DISPATCH_MEMBER})\b")
CALLBACK_FIELD = re.compile(rf"(?:->|\.)\s*({CALLBACK_NAME})\b")
CORE_DISPATCH = re.compile(rf"\b({DISPATCH_NAME})\b|(?:->|\.)\s*({DISPATCH_MEMBER})\b")
HANDLER_ASSIGNMENT = re.compile(r"\s*=(?!=)")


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


def check_examples():
    # Packet bypass and unpublished rollback are both legal. Each line
    # owns its dispatch slots even when two lines use the same path.
    examples = [
        ("self->fnInitU = receive;\nself->fnFinishD = finish;", []),
        ("tunnelBypassLine(t, packet); lineReleaseUnregistered(unpublished);", []),
        ("lineRegisterCreator(l, t); lineTunnelIsAttached(l, t);", []),
        ("lineGetState(l, t); lineHasParticipants(l); tunnelIsEnabledForLine(t, l);", []),
        ("size_t slot_count = 2;", []),
        ("line-> /* private */ slot_count = 0;", [(1, "slot_count")]),
        ("lineCheckout(0, pools, 0, count);", [(1, "lineCheckout")]),
        ('log("fnCloseFrom"); /* l->slot_storage */ // t->fnEstU', []),
        ("send(t->fnPayloadD);", [(1, "fnPayloadD")]),
        ("if (t.fnFinishU == NULL) return;", [(1, "fnFinishU")]),
        ("t->fnDispatchFlow(next, l, kind, true, buf, t);", [(1, "fnDispatchFlow")]),
        ("t->fnCloseFrom = close;", [(1, "fnCloseFrom")]),
        ("save(t->fnSetPayloadBlocked);", [(1, "fnSetPayloadBlocked")]),
        ("tunnelBindHostCallbacks(t);", [(1, "tunnelBindHostCallbacks")]),
        ("memoryCopy(dst->slot_storage,\n src->slot_storage, n);",
         [(1, "slot_storage"), (2, "slot_storage")]),
        ("l->participant_count++;", [(1, "participant_count")]),
        ("line->\n slot_count = 0;", [(2, "slot_count")]),
        ("line.backlog_count = 0; line.payload_budgets = NULL;", [(1, "backlog_count"), (1, "payload_budgets")]),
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
