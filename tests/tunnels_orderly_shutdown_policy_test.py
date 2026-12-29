#!/usr/bin/env python3
"""Category-B orderly-shutdown source policy checker.

Category D (tests/tunnels_abort_policy_test.py) pins the failures that must kill the process
immediately. This checker pins the opposite policy: a runtime failure that leaves the process
structurally valid but unable to continue correctly must

    release caller-owned buffers, handles and locks;     call requestProgramShutdown(1);     fall
back to abortProgramNow(1) only if the worker-0 handoff was refused;     return through the current
callback without doing any further work.

Every site is identified by (relative source path, exact function name) and never by a line number.
Function bodies are extracted with the lexical C scanner in wwtest.source_policy, which blanks
comments, string literals and character literals before any call is counted, so a commented-out or
quoted lookalike can never satisfy a candidate.

Usage:     python3 tests/tunnels_orderly_shutdown_policy_test.py [--mutation-test|-m] CTest:
waterwall.tunnels_orderly_shutdown_policy_test."""
import os
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, os.environ.get("WATERWALL_TEST_SUPPORT_DIR",
                                str(Path(__file__).resolve().parent / "support" / "python")))

from wwtest.source_policy import (  # noqa: E402
    ROOT,
    _call_re,
    analyze,
    count_calls,
    line_of,
    resolve_function,
)

# ---------------------------------------------------------------------------
# Manifests
# ---------------------------------------------------------------------------
#
# Category-B implementations. Each entry is:
#
#   (relative path,
#    exact function name,
#    tuple of expected exit-code expressions, in source order, one per
#      request/fallback site,
#    tuple of anchors that must appear before the first request, in order,
#    short classification description)
#
# Check the diagnostic severity and cleanup steps that must precede the request.
# The roundtrip runner owns the TesterClient success marker.

CATEGORY_B = [
    # ------------------------------------------------------------------
    # Converted by the orderly-runtime-failure audit.
    # ------------------------------------------------------------------
    ("tunnels/AuthenticationClient/common/progress.c", "requiredWorkFailed",
     ("1",),
     ("mutexUnlock(&ts->control_mutex);",
      "if (stopping)",
      "return;", "LOGF("),
     "required work failure after cancellation or owner-local refusal classification"),
    ("tunnels/PacketsToStream/instance/start.c", "packetstostreamStartWorkerTimer",
     ("1",),
     ("LOGF(",),
     "per-worker task: required heartbeat timer could not be created"),
    ("tunnels/PacketsToStream/common/helpers.c", "packetstostreamSendSensitivePing",
     ("1",),
     ("packetstostreamArmTimeoutTimer(t, lineGetWID(packet_line))", "LOGF(",
      "lineReuseBuffer(packet_line, buf);"),
     "sensitive-mode ping: the heartbeat is recycled before the request"),
    ("tunnels/PacketGenerator/common/helpers.c", "packetgeneratorReportInitialTimerFailure",
     ("1",),
     ("LOGF(",),
     "per-worker task: initial deadline timer could not be created"),
    ("tunnels/PacketGenerator/common/helpers.c", "packetgeneratorReportTimerRearmFailure",
     ("1",),
     ("LOGF(",),
     "per-worker task: an existing deadline timer could not be rearmed"),
    ("tunnels/TesterClient/common/helpers.c", "testerclientReportFailure",
     ("1",),
     ("LOGE(",),
     "test driver: the single TesterClient runtime-verdict helper"),
    ("tunnels/TesterServer/common/helpers.c", "testerserverReportFailure",
     ("1",),
     ("LOGE(",),
     "test driver: the single TesterServer runtime-verdict helper"),
    # ------------------------------------------------------------------
    # Pre-existing implementations this policy was derived from. They are
    # covered here so the reference pattern cannot regress either.
    # ------------------------------------------------------------------
    ("ww/devices/tun/tun_linux.c", "tundeviceNoteUnexpectedThreadExit",
     ("1",),
     ("LOGE(",),
     "reference: published Linux TUN device I/O thread failure"),
    ("ww/devices/tun/tun_linux_reader.c", "tunReaderRun",
     ("1",),
     ("failed_from == kTunLifecycleUp", "quiescenceGateLeave(&generation->gate);"),
     "reference: published Linux TUN worker receive failure after leaving its gate"),
    ("ww/devices/tun/tun_darwin.c", "tundeviceNoteUnexpectedThreadExit",
     ("1",),
     ("LOGE(",),
     "reference: published Darwin TUN device I/O thread failure"),
    ("ww/devices/tun/tun_windows.c", "tunWindowsReaderRequestShutdown",
     ("1",),
     ("if (failed &&",),
     "published Windows TUN reader failure after native and worker admission settle"),
    ("tunnels/PacketCounter/common/helpers.c", "packetcounterFinalizeReport",
     ("1", "0"),
     ("mutexUnlock(&state->state_mutex);",
      "LOGF("),
     "reference: runtime report-write failure, then Category-A completion"),
    ("tunnels/SpeedTestClient/common/helpers.c", "speedtestclientCleanup",
     ("final_success ? 0 : 1",),
     ("speedtestclientDetachStream(state, l, stream_id);", "mutexUnlock(&state->aggregate_mutex);",
      "speedtestclientLinestateDestroy(ls);", "speedtestclientLogAggregate(t, final_success);"),
     "reference: final speed-test result, success or failure"),
    ("tunnels/TesterClient/common/helpers.c", "testerclientRequestSuccessfulShutdown",
     ("0",),
     ("LOGI(",),
     "reference: Category-A completion isolated from every invariant abort"),
]


# Callers that must stop as soon as a helper reports "shutdown requested".
# Each entry lists source snippets that must appear in the body in this exact
# relative order; the guard's own `return;` is one of them, so deleting it
# breaks the sequence.
#
#   (relative path, function, ordered snippets, description)

CALLER_STOPS = [
    ("tunnels/AuthenticationClient/instance/start.c", "authenticationclientStartPingTimer",
     ("authenticationclientRequiredWorkFailed(t,",
      "return false;", "weventSetUserData(ts->ping_timer, t);"),
     "failed ping timer delegates shutdown policy and stops initialization"),
    ("tunnels/AuthenticationClient/common/sync.c", "authenticationclientStartSyncTimer",
     ("authenticationclientRequiredWorkFailed(t,",
      "return false;", "weventSetUserData(ts->sync_timer, t);"),
     "failed sync timer delegates shutdown policy and stops initialization"),
    ("tunnels/AuthenticationClient/common/ledger_store.c", "authenticationclientLedgerStart",
     ("authenticationclientRequiredWorkFailed(t,",
      "return false;", "weventSetUserData(ts->journal_timer, t);"),
     "failed journal timer delegates shutdown policy and stops initialization"),
    ("ww/devices/tun/tun_windows.c", "tunWindowsReaderReady",
     ("quiescenceGateLeave(&reader->gate);", "tunWindowsReaderRequestShutdown(failed);"),
     "Windows native notification releases admission before reporting required-post failure"),
    ("ww/devices/tun/tun_windows.c", "tunWindowsReaderRun",
     ("quiescenceGateLeave(&reader->gate);", "tunWindowsReaderUnref(reader);",
      "tunWindowsReaderRequestShutdown(failed);"),
     "Windows receive callback releases admission and its token before failure handoff"),
    ("tunnels/AuthenticationClient/instance/start.c", "authenticationclientStartOnWorker0",
     ("if (! authenticationclientStartPingTimer(worker, t, ts))",
      "return;",
      "if (! authenticationclientStartSyncTimer(t) || ! authenticationclientLedgerStart(t))",
      "return;",
      "authenticationclientOpenControlLine(t);"),
     "a failed ping, sync or journal timer must stop before the control line is opened"),
    ("tunnels/PacketGenerator/common/helpers.c", "packetgeneratorSendReadyPackets",
     ("if (packetgeneratorWaitUntilDeadline(slot, current_deadline_ms) != kPacketGeneratorDeadlineReady)",
      "return;",
      "packetgeneratorResolvePacketView(",
      "slot->next_packet_index = current_index + 1U;"),
     "only a reached deadline may resolve a packet view or advance the index"),
    ("tunnels/PacketGenerator/common/helpers.c", "packetgeneratorWaitUntilDeadline",
     ("if (! packetgeneratorArmWorkerTimer(slot, (remaining_ms == 0U) ? 1U : remaining_ms))",
      "return kPacketGeneratorDeadlineShutdownRequested;"),
     "a timer failure must never be reported as a reached deadline"),
    ("tunnels/PacketsToStream/common/helpers.c", "packetstostreamSendSensitivePing",
     ("if (! packetstostreamArmTimeoutTimer(t, lineGetWID(packet_line)))",
      "lineReuseBuffer(packet_line, buf);",
      "return;",
      "ls->awaiting_pong"),
     "the pong state is only published after the timeout timer is armed"),
]


# Immediate tester invariants are checked alongside the other terminal
# diagnostic/abort pairs in tunnels_abort_policy_test.py. Here the tester
# still owns a buffer when chunk verification fails. Each branch must recycle
# that buffer before calling its verdict helper.
RECYCLE_BEFORE_VERDICT = [
    ("tunnels/TesterClient/downstream/payload.c", "testerclientTunnelDownstreamPayloadStateless", ("buf",)),
    ("tunnels/TesterClient/downstream/payload.c", "testerclientTunnelDownstreamPayloadAfterAffinity",
     ("buf", "buf")),
    ("tunnels/TesterServer/common/helpers.c", "testerserverHandlePacketRequestPayload", ("buf",)),
    ("tunnels/TesterServer/common/helpers.c", "testerserverHandlePacketStatelessRequestPayload", ("buf",)),
    ("tunnels/TesterServer/upstream/payload.c", "testerserverTunnelUpstreamPayloadAfterAffinity", ("buf",)),
]

_CHUNK_FAILURE = re.compile(
    r"\bif\s*\(\s*!\s*(testerclient|testerserver)Verify(?:(?:StatelessPacket)?Chunk|StreamInput)\s*\("
    r"\s*t\s*,\s*l\s*,\s*(\w+)\s*(?:,[^;{}]*)?\)\s*\)\s*\{([^{}]*)\}"
)


# Retryable worker paths: an operational rejection of one line is local. These
# must call none of the three process-exit APIs and must return locally.
#
#   (relative path, function, ordered snippets, description)

RETRYABLE_LOCAL = [
]


# Synchronous startup failures propagate through the bounded startup-result
# collector. They do not request process shutdown from inside a startup stage
# and must never appear in the Category-B manifest.
#
#   (relative path, function, expected startupFailureRecord count, description)

MAIN_THREAD_STARTUP = [
    ("tunnels/PacketGenerator/common/helpers.c", "packetgeneratorPrepareRuntime", 11,
     "prepare-time validation and materialization"),
    ("tunnels/AuthenticationServer/instance/start.c", "authenticationserverTunnelOnStart", 3,
     "save, measurement and session expiry timer creation on the main thread"),
    ("tunnels/SpeedTestClient/instance/start.c", "speedtestclientTunnelOnStart", 1,
     "startup message allocation"),
    ("tunnels/TesterClient/instance/prepare.c", "testerclientTunnelOnPrepare", 2,
     "prepare-time validation"),
    ("tunnels/TesterServer/instance/prepair.c", "testerserverTunnelOnPrepair", 2,
     "packet line validation and per-worker setup admission before readers start"),
    ("ww/managers/socket_manager.c", "listenTcpSinglePort", 1,
     "main-thread listener publication"),
    ("ww/managers/socket_manager.c", "installPendingIptablesRules", 7,
     "main-thread iptables publication"),
]


PROCESS_EXIT_CALLS = ("abortProgramNow", "requestProgramShutdown", "terminateProgram")

_REQUEST_CALL_RE = re.compile(r"\brequestProgramShutdown\s*\(")
_STARTUP_FAILURE_RE = re.compile(r"\bstartupFailureRecord\s*\(")
_HARD_ABORT_RE = re.compile(r"\babortProgramNow\s*\(\s*1\s*\)\s*;")
_FILE_CACHE = {}


def read_source(rel_path, source_overrides):
    if source_overrides and rel_path in source_overrides:
        return source_overrides[rel_path]
    if rel_path not in _FILE_CACHE:
        full_path = os.path.join(ROOT, rel_path)
        if not os.path.exists(full_path):
            return None
        with open(full_path, "r", encoding="utf-8") as handle:
            _FILE_CACHE[rel_path] = handle.read()
    return _FILE_CACHE[rel_path]


def _close_paren(masked, open_paren):
    depth = 0
    for i in range(open_paren, len(masked)):
        if masked[i] == "(":
            depth += 1
        elif masked[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def request_sites(masked, source, span, first_request_reported):
    """Return (sites, problems) for every requestProgramShutdown() in a body.

    A site is well formed when the call is negated and its failure branch opens
    immediately and reaches abortProgramNow(1) before that branch closes, which
    is the required

        if (! requestProgramShutdown(code))
        {
            abortProgramNow(1);
        }

    shape. A leading condition (``x && ! requestProgramShutdown(1)``) and a
    resource release before the fallback are both allowed; anything else is
    reported.
    """
    sites = []
    problems = []

    for match in _REQUEST_CALL_RE.finditer(masked, span[0], span[1]):
        start = match.start()
        prefix = masked[span[0]:start].rstrip()
        if not prefix.endswith("!"):
            problems.append("the result of requestProgramShutdown() at line %d is not tested with `!`"
                            % line_of(source, start))
            continue

        close = _close_paren(masked, match.end() - 1)
        if close < 0 or close >= span[1]:
            problems.append("unterminated requestProgramShutdown() call at line %d" % line_of(source, start))
            continue

        code = " ".join(source[match.end():close].split())

        # The failure branch must open before anything else and must reach the
        # hard fallback before it closes again.
        rest = masked[close + 1:span[1]]
        open_brace = rest.find("{")
        if open_brace < 0:
            problems.append("requestProgramShutdown() at line %d has no failure branch"
                            % line_of(source, start))
            continue

        close_brace = rest.find("}", open_brace)
        branch = rest[open_brace:close_brace if close_brace >= 0 else len(rest)]
        fallback = _HARD_ABORT_RE.search(branch)
        if not fallback:
            problems.append("requestProgramShutdown() at line %d has no abortProgramNow(1) fallback"
                            % line_of(source, start))
            continue

        # Some failures already emitted a write-through diagnostic before
        # requesting shutdown. Other sites must report the failed handoff.
        if (sites or not first_request_reported) and not _call_re("LOGF").search(branch, 0, fallback.start()):
            problems.append("requestProgramShutdown() at line %d needs LOGF before the fallback"
                            % line_of(source, start))

        sites.append((start, code))

    return sites, problems


def snippet_positions(source, span, snippets):
    """Match ``snippets`` as an in-order subsequence of the body.

    Returns ``(positions, missing_index)``. ``positions`` holds the ``(start,
    end)`` offsets of each snippet matched so far, so a mutation can delete
    exactly the occurrence this policy depends on rather than an unrelated
    earlier one with the same text.
    """
    positions = []
    cursor = span[0]
    for index, snippet in enumerate(snippets):
        pattern = _call_re(snippet[:-1]) if snippet.endswith("(") else re.compile(re.escape(snippet))
        match = pattern.search(source, cursor, span[1])
        if not match:
            return positions, index
        positions.append(match.span())
        cursor = match.end()
    return positions, -1


def chunk_failures(masked, span):
    """Yield the checked buffer, recycle and verdict in each refusal block."""
    for match in _CHUNK_FAILURE.finditer(masked, *span):
        side, buf, _ = match.groups()
        branch = match.span(3)
        recycle = re.compile(r"\blineReuseBuffer\s*\(\s*l\s*,\s*%s\s*\)\s*;" % buf).search(masked, *branch)
        verdict = _call_re(side + "Fail").search(masked, *branch)
        yield buf, recycle, verdict


# ---------------------------------------------------------------------------
# Policy verification
# ---------------------------------------------------------------------------

def _resolve(rel_path, function, label, errors, source_overrides):
    content = read_source(rel_path, source_overrides)
    if content is None:
        errors.append("[%s] Source file missing: %s" % (label, rel_path))
        return None, None
    span = resolve_function(content, rel_path, function, label, errors)
    if span is None:
        return None, None
    return content, span


def verify_policy(source_overrides=None):
    errors = []
    checked = {"category_b": 0, "requests": 0, "callers": 0,
               "recycles": 0, "retryable": 0, "startup": 0}

    category_b_keys = set()

    for rel_path, function, codes, anchors, description in CATEGORY_B:
        label = "Category-B: %s" % description
        key = (rel_path, function)
        if key in category_b_keys:
            errors.append("Duplicate Category-B entry for %s::%s" % key)
            continue
        category_b_keys.add(key)

        content, span = _resolve(rel_path, function, label, errors, source_overrides)
        if span is None:
            continue

        checked["category_b"] += 1
        masked, _ = analyze(content)
        body_line = line_of(content, span[0])

        # 3: a converted site may never fall back to the legacy entry point.
        retained = count_calls(masked, span, "terminateProgram")
        if retained != 0:
            errors.append("[%s] %s::%s (line %d) still calls terminateProgram() %d time(s)"
                          % (label, rel_path, function, body_line, retained))

        # 1 & 2: every request is present, negated and paired with a fallback.
        sites, problems = request_sites(masked, content, span, first_request_reported="LOGF(" in anchors)
        for problem in problems:
            errors.append("[%s] %s::%s: %s" % (label, rel_path, function, problem))

        actual_codes = tuple(code for _offset, code in sites)
        if actual_codes != tuple(codes):
            errors.append("[%s] %s::%s (line %d) has request/fallback exit codes %r, expected %r"
                          % (label, rel_path, function, body_line, actual_codes, tuple(codes)))
            continue

        checked["requests"] += len(sites)

        # A Category-B function carries exactly one hard abort per request: the
        # fallback. A stray abort here would be an unclassified Category-D site.
        aborts = count_calls(masked, span, "abortProgramNow")
        if aborts != len(sites):
            errors.append("[%s] %s::%s (line %d) has %d abortProgramNow() call(s) for %d request(s); "
                          "mixed classifications belong in separate functions"
                          % (label, rel_path, function, body_line, aborts, len(sites)))

        # 4: the diagnostic and the cleanup this callback owns come first.
        first_request = sites[0][0]
        _positions, missing = snippet_positions(masked, (span[0], first_request), anchors)
        if missing >= 0:
            errors.append("[%s] %s::%s (line %d) is missing anchor %r before its first request "
                          "(or it moved after it)"
                          % (label, rel_path, function, body_line, anchors[missing]))

    # 5: a caller must stop as soon as a helper reports shutdown-requested.
    for rel_path, function, snippets, description in CALLER_STOPS:
        label = "caller stop: %s" % description
        content, span = _resolve(rel_path, function, label, errors, source_overrides)
        if span is None:
            continue

        checked["callers"] += 1
        _positions, missing = snippet_positions(analyze(content)[0], span, snippets)
        if missing >= 0:
            errors.append("[%s] %s::%s (line %d) is missing %r, or it no longer follows the "
                          "preceding step" % (label, rel_path, function,
                                              line_of(content, span[0]), snippets[missing]))

    for rel_path, function, buffers in RECYCLE_BEFORE_VERDICT:
        content, span = _resolve(rel_path, function, "buffer ownership", errors, source_overrides)
        if span is None:
            continue
        failures = list(chunk_failures(analyze(content)[0], span))
        if sorted(buf for buf, _, _ in failures) != sorted(buffers):
            errors.append("%s::%s expected chunk verification failure branches for %r"
                          % (rel_path, function, buffers))
        for buf, recycle, verdict in failures:
            checked["recycles"] += 1
            if not recycle or not verdict or recycle.start() > verdict.start():
                errors.append("%s::%s must recycle %s before reporting failed chunk verification"
                              % (rel_path, function, buf))

    # 7: a retryable rejection stays local.
    for rel_path, function, snippets, description in RETRYABLE_LOCAL:
        label = "retryable: %s" % description
        content, span = _resolve(rel_path, function, label, errors, source_overrides)
        if span is None:
            continue

        checked["retryable"] += 1
        masked, _ = analyze(content)
        for call_name in PROCESS_EXIT_CALLS:
            used = count_calls(masked, span, call_name)
            if used != 0:
                errors.append("[%s] %s::%s calls %s() %d time(s); one rejected line is not a "
                              "process-wide failure" % (label, rel_path, function, call_name, used))

        _positions, missing = snippet_positions(analyze(content)[0], span, snippets)
        if missing >= 0:
            errors.append("[%s] %s::%s is missing %r" % (label, rel_path, function, snippets[missing]))

    # 8: synchronous startup failures report status to the top-level owner.
    for rel_path, function, expected, description in MAIN_THREAD_STARTUP:
        label = "startup failure: %s" % description
        if (rel_path, function) in category_b_keys:
            errors.append("[%s] %s::%s is a main-thread startup site and must not be in the "
                          "Category-B manifest" % (label, rel_path, function))
            continue

        content, span = _resolve(rel_path, function, label, errors, source_overrides)
        if span is None:
            continue

        checked["startup"] += 1
        masked, _ = analyze(content)
        actual = len(_STARTUP_FAILURE_RE.findall(masked, span[0], span[1]))
        if actual != expected:
            errors.append("[%s] %s::%s has %d startupFailureRecord() call(s), expected %d"
                          % (label, rel_path, function, actual, expected))

        for call_name in PROCESS_EXIT_CALLS:
            used = count_calls(masked, span, call_name)
            if used != 0:
                errors.append("[%s] %s::%s calls %s() %d time(s); startup stages must propagate status"
                              % (label, rel_path, function, call_name, used))

    return errors, checked


# ---------------------------------------------------------------------------
# Mutation testing
# ---------------------------------------------------------------------------

def _body(content, function):
    _masked, definitions = analyze(content)
    return definitions[function][0]


def mutate_drop_request(content, function):
    """Neutralize the orderly request while leaving the fallback branch."""
    masked = analyze(content)[0]
    span = _body(content, function)
    match = _REQUEST_CALL_RE.search(masked, span[0], span[1])
    close = _close_paren(masked, match.end() - 1)
    return content[:match.start()] + "false" + content[close + 1:]


def mutate_drop_fallback(content, function):
    masked = analyze(content)[0]
    span = _body(content, function)
    match = _HARD_ABORT_RE.search(masked, span[0], span[1])
    return content[:match.start()] + content[match.end():]


def mutate_drop_ordered_snippet(content, function, snippets, index):
    """Delete exactly the occurrence the ordered policy check matched."""
    span = _body(content, function)
    positions, missing = snippet_positions(analyze(content)[0], span, snippets)
    if missing >= 0:
        raise AssertionError("snippet %r not found in %s()" % (snippets[missing], function))
    start, end = positions[index]
    return content[:start] + content[end:]


def mutate_drop_call(content, function, call):
    span = _body(content, function)
    start = content.find(call, span[0], span[1])
    if start < 0:
        raise AssertionError("call %r not found in %s()" % (call, function))
    return content[:start] + content[start + len(call):]


class MutationRunner:
    def __init__(self):
        self.applied = 0
        self.escaped = []

    def expect_failure(self, label, rel_path, mutated):
        self.applied += 1
        errors, _checked = verify_policy({rel_path: mutated})
        if not errors:
            self.escaped.append(label)


def run_mutation_tests():
    print("Running mutation tests on the orderly-shutdown checker...")
    runner = MutationRunner()

    # 1 & 2: the request and its fallback must each be independently required.
    for rel_path, function, _codes, _anchors, _description in CATEGORY_B:
        content = read_source(rel_path, None)
        runner.expect_failure("%s::%s drop orderly request" % (rel_path, function),
                              rel_path, mutate_drop_request(content, function))
        runner.expect_failure("%s::%s drop hard fallback" % (rel_path, function),
                              rel_path, mutate_drop_fallback(content, function))

    # 3: the immediate caller return must be required.
    for rel_path, function, snippets, _description in CALLER_STOPS:
        content = read_source(rel_path, None)
        for index, snippet in enumerate(snippets):
            if not snippet.startswith("return"):
                continue
            runner.expect_failure(
                "%s::%s drop %r at step %d" % (rel_path, function, snippet, index + 1),
                rel_path, mutate_drop_ordered_snippet(content, function, snippets, index))

    # Recycle the exact packet or stream chunk before reporting the failure.
    for rel_path, function, _buffers in RECYCLE_BEFORE_VERDICT:
        content = read_source(rel_path, None)
        for buf, recycle, _verdict in chunk_failures(analyze(content)[0], _body(content, function)):
            runner.expect_failure(
                "%s::%s drop recycle of %s" % (rel_path, function, buf),
                rel_path, content[:recycle.start()] + content[recycle.end():])

    # 6: the WireGuard local return must be required, and any process-exit API
    #    smuggled into that path must be rejected.
    for rel_path, function, snippets, _description in RETRYABLE_LOCAL:
        content = read_source(rel_path, None)
        for index, snippet in enumerate(snippets):
            if not snippet.startswith("return"):
                continue
            runner.expect_failure("%s::%s drop %r" % (rel_path, function, snippet),
                                  rel_path,
                                  mutate_drop_ordered_snippet(content, function, snippets, index))

        span = _body(content, function)
        for call_name in PROCESS_EXIT_CALLS:
            injected = content[:span[0] + 1] + "\n    %s(1);" % call_name + content[span[0] + 1:]
            runner.expect_failure("%s::%s gained %s()" % (rel_path, function, call_name),
                                  rel_path, injected)

    # 7: a startup site must not silently lose its explicit status report.
    for rel_path, function, _expected, _description in MAIN_THREAD_STARTUP:
        content = read_source(rel_path, None)
        runner.expect_failure("%s::%s drop one startupFailureRecord()" % (rel_path, function),
                              rel_path, mutate_drop_call(content, function, "startupFailureRecord(1);"))

    if runner.escaped:
        print("Mutation testing FAILED: %d mutation(s) were not detected:" % len(runner.escaped))
        for label in runner.escaped:
            print("  - %s" % label)
        return False

    print("  %d mutations applied, all detected." % runner.applied)
    return True


def main():
    errors, checked = verify_policy()

    if errors:
        print("Orderly Shutdown Policy Check FAILED with %d error(s):" % len(errors))
        for error in errors:
            print("  - %s" % error)
        sys.exit(1)

    print("Orderly Shutdown Policy Check PASSED: %d request/fallback site(s) across %d Category-B "
          "function(s), %d caller stop(s), %d buffer-ownership site(s), "
          "%d retryable path(s), %d startup-status site(s)."
          % (checked["requests"], checked["category_b"], checked["callers"],
             checked["recycles"], checked["retryable"], checked["startup"]))

    if "--mutation-test" in sys.argv or "-m" in sys.argv:
        if not run_mutation_tests():
            sys.exit(1)


if __name__ == "__main__":
    main()
