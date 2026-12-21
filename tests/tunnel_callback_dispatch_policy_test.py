#!/usr/bin/env python3
"""Keep tunnel flow and retirement on the public dispatch helpers.

Scan tunnel C sources and headers for callback-field reads, direct dispatch
and access to line participation masks. Only node handlers may be assigned.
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


CALLBACK_FIELD = re.compile(r"(?:->|\.)\s*(fn(?:Init|Est|Payload|Finish|Pause|Resume)[UD])\b")
CORE_DISPATCH = re.compile(
    r"\b(tunnelBindHostCallbacks|lineRegisterParticipant|enabled_tunnels_mask|attached_tunnels_mask|"
    r"fn(?:DispatchFlow|CloseFrom|MakeTransparent|BypassPacket|SlotRetiring|NeighborAttached|SetPayloadBlocked))\b"
)
HANDLER_ASSIGNMENT = re.compile(r"\s*=(?!=)")


def violations(source: str):
    masked = mask_source(source)
    for match in CALLBACK_FIELD.finditer(masked):
        if not HANDLER_ASSIGNMENT.match(masked, match.end()):
            yield line_of(masked, match.start()), match.group(1)
    for match in CORE_DISPATCH.finditer(masked):
        yield line_of(masked, match.start()), match.group(1)


def check_examples():
    # Packet bypass and unpublished rollback are both legal. Participant
    # masks are private even when the new line will use the same path.
    examples = [
        ("self->fnInitU = receive;\nself->fnFinishD = finish;", []),
        ("tunnelBypassLine(t, packet); lineReleaseUnregistered(unpublished);", []),
        ("lineRegisterCreator(l, t); lineTunnelIsAttached(l, t);", []),
        ('log("fnCloseFrom"); /* l->attached_tunnels_mask */ // t->fnEstU', []),
        ("send(t->fnPayloadD);", [(1, "fnPayloadD")]),
        ("if (t.fnFinishU == NULL) return;", [(1, "fnFinishU")]),
        ("t->fnDispatchFlow(next, l, kind, true, buf, t);", [(1, "fnDispatchFlow")]),
        ("t->fnCloseFrom = close;", [(1, "fnCloseFrom")]),
        ("save(t->fnSetPayloadBlocked);", [(1, "fnSetPayloadBlocked")]),
        ("tunnelBindHostCallbacks(t);", [(1, "tunnelBindHostCallbacks")]),
        ("memoryCopy(dst->enabled_tunnels_mask,\n src->enabled_tunnels_mask, n);",
         [(1, "enabled_tunnels_mask"), (2, "enabled_tunnels_mask")]),
        ("l->attached_tunnels_mask[0] |= 1;", [(1, "attached_tunnels_mask")]),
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
        # Most files, including vendored dependencies, have no relevant fields.
        if not CALLBACK_FIELD.search(source) and not CORE_DISPATCH.search(source):
            continue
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
