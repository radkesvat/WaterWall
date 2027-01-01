#!/usr/bin/env python3
"""Source policy checks for worker thread identity and worker-context rules.

Two families of rules live here:

  * identity  - who may bind a thread to a worker slot at all;
  * context   - how code reaches worker-local state once it is bound.

The context rules exist because the failure mode they prevent is silent: a
`getWorkerBufferPool(getWID())` on an unregistered thread used to index a
shortcut array with the sentinel WID rather than fail. Every allowlist entry
below is a deliberate, reviewed exception - diagnostics that intentionally print
the sentinel, and the low-level identity implementation itself.
"""

import os
import re
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR", str(ROOT / "tests/support/python")))
from wwtest.source_policy import analyze, line_of, mask_source

SEARCH_DIRS = [ROOT / "core", ROOT / "ww", ROOT / "tunnels", ROOT / "scripts", ROOT / "tests"]

TL_WID_ASSIGNMENT_RE = re.compile(r"\btl_wid\s*=")
TEST_BIND_RE = re.compile(r"\btestWorker(?:Unbind|Bind)WID\b")
PROD_BIND_RE = re.compile(r"\bworker(?:Unbind|Bind)CurrentThread\b")

# A cast hides an incompatible first parameter from the compiler, including
# in fixtures that call the same dispatcher as production.
WORKER_CALLBACK_CAST_RE = re.compile(r"\(\s*WorkerMessageCallback\s*\)\s*(?=[A-Za-z_(&])")

# `getWorkerXxx(getWID())` - a current-worker resource fetched by indexing with
# an unvalidated WID. Use the getCurrentWorkerXxx() accessors instead.
NESTED_CURRENT_WORKER_RE = re.compile(
    r"\bgetWorker(?:BufferPool|Loop|ContextPool|WiosPool|NowMS|NowUS)?\s*\(\s*getWID\s*\(\s*\)\s*\)"
)

# Raw worker-0 ownership decisions. currentThreadOwnsWorker(0) says the
# same thing and cannot be passed by an unregistered thread.
RAW_WORKER_ZERO_RE = re.compile(r"getWID\s*\(\s*\)\s*(?:==|!=)\s*0\b|\b0\s*(?:==|!=)\s*getWID\s*\(\s*\)")

# Raw affinity comparisons between the current thread and some other WID.
RAW_WID_COMPARISON_RE = re.compile(
    r"getWID\s*\(\s*\)\s*(?:==|!=)\s*[A-Za-z_(]|"
    r"\b(?:lineGetWID\s*\([^)]*\)|[A-Za-z_][A-Za-z0-9_.\->]*wid)\s*(?:==|!=)\s*getWID\s*\(\s*\)"
)

# Direct two-argument message handlers own their buffer. A registered
# operation has a third call-context parameter and its own response contract.
TUNNEL_API_DEFINITION_RE = re.compile(
    r"\bapi_result_t\s+(\w+)\s*\(\s*tunnel_t\s*\*\s*\w+\s*,\s*sbuf_t\s*\*\s*(\w+)\s*\)\s*(?=\{)"
)
TUNNEL_API_RECYCLE_RE = re.compile(r"\bbufferpoolReuseBuffer\s*\(\s*getWorkerBufferPool")
TUNNEL_API_SHARED_HELPER_RE = re.compile(
    r"\breturn\s+tunnelapi(?:RecycleMessage|UnsupportedMessage)\s*\(\s*(\w+)\s*\)\s*;"
)

# A tunnel API owns its input buffer. Discarding it without releasing it leaks
# the buffer back to nobody, so the discard idioms are banned outright.
TUNNEL_API_DISCARD_RE = re.compile(r"^\s*(?:discard\s+message|\(\s*void\s*\)\s*message)\s*;")

ALLOWED_TL_WID_FILES = {
    (ROOT / "ww" / "instance" / "worker.c").resolve(),
    (ROOT / "ww" / "instance" / "worker.h").resolve(),
}

ALLOWED_PROD_BIND_PRODUCTION_FILES = {
    (ROOT / "ww" / "instance" / "worker.c").resolve(),
    (ROOT / "ww" / "instance" / "worker.h").resolve(),
    (ROOT / "ww" / "instance" / "global_state.c").resolve(),
}

# The checked accessors are implemented in terms of getWID(), so the files that
# define them are exempt from the nesting rule (rule 4).
ALLOWED_NESTED_CURRENT_WORKER_FILES = {
    (ROOT / "ww" / "instance" / "global_state.c").resolve(),
    (ROOT / "ww" / "instance" / "global_state.h").resolve(),
}

# The identity predicate itself must compare getWID() against the requested WID.
# Exempt that function, not its whole file: an assert-only affinity check added to
# another worker.c function must still be rejected by rules 5 and 6.
ALLOWED_RAW_WID_COMPARISON_REGIONS = {
    (ROOT / "ww" / "instance" / "worker.c").resolve(): re.compile(
        r"\bbool\s+currentThreadOwnsWorker\s*\([^)]*\)\s*\{[^{}]*\}", re.DOTALL
    ),
}

# Tunnel API entry points that legitimately manage their own pool ownership.
ALLOWED_TUNNEL_API_FILES = {
    # TlsClient returns a generated buffer and must keep the exact originating
    # pool for the request and the response through every error path.
    (ROOT / "tunnels" / "TlsClient" / "instance" / "api.c").resolve(),
}


def is_comment(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("/*")


def allowed_raw_wid_comparison_lines(path: Path, text: str) -> set[int]:
    """Return lines inside the one reviewed identity-predicate implementation."""

    region_re = ALLOWED_RAW_WID_COMPARISON_REGIONS.get(path)
    if region_re is None:
        return set()

    allowed: set[int] = set()
    for match in region_re.finditer(text):
        first_line = text.count("\n", 0, match.start()) + 1
        last_line = text.count("\n", 0, match.end()) + 1
        allowed.update(range(first_line, last_line + 1))
    return allowed


def unconsumed_tunnel_api_messages(text: str) -> list[tuple[int, str, str]]:
    missing = []
    masked, definitions = analyze(text)
    for signature in TUNNEL_API_DEFINITION_RE.finditer(masked):
        name, message = signature.groups()
        for start, end in definitions.get(name, []):
            if start != signature.end():
                continue
            calls = TUNNEL_API_SHARED_HELPER_RE.finditer(masked, start, end)
            if not any(call[1] == message for call in calls):
                missing.append((line_of(text, start), name, message))
    return missing


def check_api_matcher(violations: list[str]) -> None:
    # Keep both sides of the rule exercised even in builds without placeholder handlers.
    sample = """
        api_result_t recycle(tunnel_t *t, sbuf_t *buf) { return tunnelapiRecycleMessage(buf); }
        api_result_t reject(tunnel_t *t, sbuf_t *buf) { return tunnelapiUnsupportedMessage(buf); }
        api_result_t missing(tunnel_t *t, sbuf_t *buf) {
            /* return tunnelapiRecycleMessage(buf); */
            return result;
        }
        api_result_t wrong(tunnel_t *t, sbuf_t *input) { return tunnelapiRecycleMessage(other); }
        api_result_t registered(tunnel_t *t, sbuf_t *buf, const node_api_call_context_t *ctx) { return result; }
    """
    found = [(name, arg) for _, name, arg in unconsumed_tunnel_api_messages(sample)]
    if found != [("missing", "buf"), ("wrong", "input")]:
        violations.append(f"tunnel API ownership self-test reported unexpected handlers: {found}")


def main() -> int:
    violations: list[str] = []
    check_api_matcher(violations)

    for sdir in SEARCH_DIRS:
        if not sdir.exists():
            continue
        for ext in ("*.c", "*.h"):
            for path in sdir.rglob(ext):
                resolved_path = path.resolve()
                is_test_file = (ROOT / "tests") in resolved_path.parents or resolved_path.parent == (ROOT / "tests")
                is_tunnel_api = path.name == "api.c" and path.parent.name == "instance"

                text = path.read_text(encoding="utf-8", errors="replace")
                if "WorkerMessageCallback" in text:
                    for cast in WORKER_CALLBACK_CAST_RE.finditer(mask_source(text)):
                        violations.append(
                            f"{path.relative_to(ROOT)}:{line_of(text, cast.start())}: "
                            "declare four void * parameters and convert the worker inside the callback"
                        )
                lines = text.splitlines()
                allowed_raw_wid_lines = allowed_raw_wid_comparison_lines(resolved_path, text)

                for line_number, line in enumerate(lines, 1):
                    # Rule 1: No direct assignment to tl_wid outside worker.c and worker.h
                    if TL_WID_ASSIGNMENT_RE.search(line) and resolved_path not in ALLOWED_TL_WID_FILES:
                        violations.append(
                            f"{path.relative_to(ROOT)}:{line_number}: direct assignment to tl_wid outside worker implementation"
                        )

                    # Rule 2: Test binding helpers (testWorkerBindWID/testWorkerUnbindWID) must not be called in production code
                    if TEST_BIND_RE.search(line) and not is_test_file and resolved_path != (ROOT / "ww" / "instance" / "worker.h").resolve():
                        violations.append(
                            f"{path.relative_to(ROOT)}:{line_number}: call to test worker binding helper in production code"
                        )

                    # Rule 3: Production binders must not be called outside approved worker entry/lifecycle files or tests
                    if PROD_BIND_RE.search(line) and not is_test_file and resolved_path not in ALLOWED_PROD_BIND_PRODUCTION_FILES:
                        violations.append(
                            f"{path.relative_to(ROOT)}:{line_number}: production call to workerBindCurrentThread/workerUnbindCurrentThread outside approved lifecycle files"
                        )

                    if is_test_file or is_comment(line):
                        continue

                    # Rule 4: No current-worker resource lookup through an unvalidated WID.
                    if NESTED_CURRENT_WORKER_RE.search(line) and resolved_path not in ALLOWED_NESTED_CURRENT_WORKER_FILES:
                        violations.append(
                            f"{path.relative_to(ROOT)}:{line_number}: getWorkerXxx(getWID()) nesting; "
                            f"use getCurrentWorkerXxx() so an unregistered thread cannot index worker 0"
                        )

                    # Rule 5: Worker-0 ownership must be a named predicate, not raw equality.
                    raw_comparison_allowed = line_number in allowed_raw_wid_lines
                    if RAW_WORKER_ZERO_RE.search(line) and not raw_comparison_allowed:
                        violations.append(
                            f"{path.relative_to(ROOT)}:{line_number}: raw getWID() == 0 worker-0 decision; "
                            f"use currentThreadOwnsWorker(0)"
                        )

                    # Rule 6: Affinity must be a named predicate, not raw equality.
                    if RAW_WID_COMPARISON_RE.search(line) and not raw_comparison_allowed:
                        violations.append(
                            f"{path.relative_to(ROOT)}:{line_number}: raw current-WID comparison; use "
                            f"currentThreadOwnsWorker(wid) or lineIsOnCurrentWorker(line)"
                        )

                    # Rule 7: Tunnel APIs consume their message through node.h's shared helpers.
                    if (
                        is_tunnel_api
                        and TUNNEL_API_RECYCLE_RE.search(line)
                        and resolved_path not in ALLOWED_TUNNEL_API_FILES
                    ):
                        violations.append(
                            f"{path.relative_to(ROOT)}:{line_number}: tunnel API recycles its message by hand; "
                            f"use tunnelapiRecycleMessage()/tunnelapiUnsupportedMessage()"
                        )

                    # Rule 8: A tunnel API owns its input buffer and must consume it.
                    if is_tunnel_api and TUNNEL_API_DISCARD_RE.match(line):
                        violations.append(
                            f"{path.relative_to(ROOT)}:{line_number}: tunnel API discards its owned input buffer; "
                            f"consume it with tunnelapiRecycleMessage()/tunnelapiUnsupportedMessage()"
                        )

                # Rule 9: A helper in another function cannot discharge this handler's ownership.
                if is_tunnel_api:
                    for line_number, name, message in unconsumed_tunnel_api_messages(text):
                        if resolved_path in ALLOWED_TUNNEL_API_FILES and name == "tlsclientTunnelApi":
                            continue
                        violations.append(
                            f"{path.relative_to(ROOT)}:{line_number}: {name} must consume {message} through "
                            f"tunnelapiRecycleMessage() or tunnelapiUnsupportedMessage()"
                        )

    if violations:
        print("\n".join(violations), file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
