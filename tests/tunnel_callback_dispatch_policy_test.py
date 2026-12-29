#!/usr/bin/env python3
"""Keep tunnel flow and retirement on the public dispatch helpers.

Scan tunnel C sources and headers for callback reads, direct
dispatch, neighbor pointers used as owners and access to private dispatch slots.
Also check runtime and fixture sources for obsolete hook fields and flow APIs.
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


PROGRESS_HOOK = r"onRetry(?:Upstream|Downstream)|onProtocolProgress"
OBSOLETE_HOOK = r"on(?:Produce|Writable|Resume|Pressure)"
OBSOLETE_API = (
    r"payloadAdmission[UD]|tunnelWakePayload|tunnel_(?:payload_(?:plan|admission)|readiness)_t|"
    r"kPayload(?:Ready|Blocked|Impossible)|"
    r"tunnelCancel(?:Upstream|Downstream)?(?:Producer|Writer|Resume)|tunnel(?:Writer|Resume)Pending|"
    r"tunnelResumeOperation|tunnel_resume_operation_t|kTunnelResume(?:None|Producer|Writer)|"
    r"tunnel(?:Manage(?:Relay)?Input|RelayInput|PressurePending)|kTunnelDecision\w+|"
    r"tunnel_(?:feedback_wait_[st]|decision_kind_t)|TunnelFeedbackFn|"
    r"tunnel(?:Decide|Continue(?:Producer)?|After(?:Linked)?Payload(?:For)?|CancelFeedback|FeedbackPending)|"
    r"tunnel(?:Block|Unblock)(?:Upstream|Downstream)Payload|tunnel(?:SetPayloadBlocked|InputBlocked)|"
    r"tunnel_flow_(?:hooks|mode)_t|TunnelPressureFn|kTunnelFlow(?:Managed|Source|Default|Pause|Resume)|"
    r"fn(?:Pause|Resume)[UD]|tunnel(?:Default|Next|Prev)?(?:Upstream|Downstream)(?:Pause|Resume|Pressure)|"
    r"contextCreate(?:Pause|Resume)"
)
CALLBACK_NAME = rf"fn(?:Init|Est|Payload|Finish|PacketPause|PacketResume)[UD]|onLineCleanup|{PROGRESS_HOOK}"
DISPATCH_NAME = (
    r"tunnelDispatchFlow|lineRegisterParticipant|lineCheckout|slot_storage|"
    r"lineSlotPhase|lineDispatchSlotOffset|lineStateOffset|kLineSlot(?:Fresh|Active|Retiring|Deferred|Transparent|Retired)|"
    r"line_dispatch_slot_[st]|dispatchSlot|bindDispatchSlot|resetDispatchSlot|resetIdlePacketSlot|"
    r"tunnel_dispatch(?:_frame|_entry)?_[st]|currentFrame|activeFrame|wakeProgress|checkProgress|"
    r"input_(?:storage|segment)_[st]|tunnel_flow_state_[st]|tunnel_input_[st]|slotInput|inputHeld|slotFlow|flowWorker|ensureFlow|"
    r"tunnelDefaultPressurePair|adapterDisabledPressurePair|tunnelValidateFlow|"
    r"flow_override_t|kFlow(?:Inherit|Manage|ExplicitRepeats|StartupReplay|Passive)|"
    r"kInput(?:Block|Hold|Replay|Callback|AllGates)|lineNeighbor|lineInput(?:Transport|IsStream|IsDatagram)|"
    r"dispatch(?:Input\w+|ResumeInput|ApplyInputResult)|"
    r"dispatchFlow\w*|dispatchMayRun|dispatchProducerHeld|dispatchSetInputGate|"
    r"dispatch(?:Worker|Schedule(?:Action)?|Abort|RequestBoundary|IsPressure|Notify)|"
    r"dispatch(?:FirstEvent|Enqueue|Unlink(?:Event)?|ReleaseBindings)|"
    r"dispatchUpdate(?:Input|ProducerLimits)|"
    r"dispatch(?:RunCallback|RunProgress|WakeProgress|RefreshProgress|CancelProgress|ReleaseInput|RevokeSlot)"
)
DISPATCH_MEMBER = (
    r"participant_count|slot_count|slot_bytes|backlog_count|pending_init|default_budget|blocked_inputs|"
    r"runnable_event_count|ready_receivers|progress_(?:slots|link|ready)|feedback_waiters|close_item|dispatch_link|dispatch_queue"
)
OWNER_HELPER = (
    r"tunnel(?:NextUpstream|PrevDownstream)(?:Init|Est|Payload|Finish)|"
    r"tunnelPacket(?:NextUpstream|PrevDownstream)(?:Pause|Resume)|"
    r"tunnelSubmitPayload|tunnelSelectUpstreamInit|"
    r"tunnelDiscardInput|"
    r"tunnel(?:RequireControlInput|HoldPressure|Release(?:Startup)?InputThen)|"
    r"tunnel(?:WriteDrain|CheckListenerRead|YieldWriter|ConsumerPaused|RetryPending|Startup(?:Hold|Open))|"
    r"tunnelInput(?:Held|Gated|Releasing|HasItem|Bytes|AwaitingResume)?|"
    r"tunnel(?:ResumeInput|YieldInput|SetInputDrainable)|line(?:Resolve|Select)InputTransport|"
    r"tunnel(?:Hold|Release)(?:Upstream|Downstream)?Input|"
    r"tunnel(?:Produce|Write)(?:Upstream|Downstream)?|tunnelYield(?:Upstream|Downstream)?Producer|"
    r"tunnelCancel(?:Upstream|Downstream)?Retry|"
    r"tunnel(?:CloseFrom|CloseSide|CloseAfterInput|FailLine|MakeTransparent|DeferFinish|CompleteFinish)|"
    r"tunnel(?:StartCloseDeadline|RequestTurn|CancelNotify|Notified|PressureChanged|RetainDrain)|"
    r"tunnelNotify(?:Pending|Delivery(?:OrParked)?|Idle|Init|Pressure|Capacity|Writable|GateOpen|ReaderGone|OutputSealed)"
)
OBSOLETE_CANDIDATE = re.compile(rf"\b(?:{OBSOLETE_HOOK}|{OBSOLETE_API})\b")
TUNNEL_CANDIDATE = re.compile(
    rf"\b(?:dispatch|producers|{CALLBACK_NAME}|{DISPATCH_NAME}|{DISPATCH_MEMBER}|{OWNER_HELPER})\b"
)
# Match retired names even when passed as function pointers.
OBSOLETE_REFERENCE = re.compile(
    rf"\b({OBSOLETE_API})\b|"
    rf"(?:->|\.)\s*({OBSOLETE_HOOK})\b|"
    rf"\bTunnelProgressFn\s+(?:\w+\s*,\s*)*({OBSOLETE_HOOK})(?=\s*[,;=])|"
    rf"(?m:^[ \t]*#[ \t]*define[ \t]+({OBSOLETE_HOOK})[ \t]+(?:{PROGRESS_HOOK})\b)"
)
PRIVATE_HEADER = re.compile(
    r'(?m)^[ \t]*(#)[ \t]*include[ \t]*[<"](?:[^"<>\n]*/)?(tunnel_(?:flow|dispatch|route|input)_internal\.h)[>"]'
)
INDEX = r"\s*\[(?:[^;\[\]{}]|\[[^;\[\]{}]*\])*\]"
CALLBACK_FIELD = re.compile(rf"(?:->|\.)\s*({CALLBACK_NAME})\b")
HANDLER_ASSIGNMENT = re.compile(r"\s*=(?!=)\s*")
CORE_DISPATCH = re.compile(
    rf"\b({DISPATCH_NAME})\b|(?:->|\.)\s*(?:({DISPATCH_MEMBER})\b|directions{INDEX}\s*\.\s*(producers)\b)|"
    r"\bdispatch\s*(?:\)\s*)*(?:->|\.)\s*(active)\b"
)
# Only the first argument of these helpers names the owner. Resolved targets
# and documented owner handles can legitimately differ from the active slot.
NEIGHBOR_OWNER = re.compile(
    rf"\b({OWNER_HELPER})\s*\(\s*(?:\(\s*(?:\*\s*)?)*\w+(?:\s*\)|{INDEX}|\s*(?:->|\.)\s*\w+)*"
    r"\s*(?:->|\.)\s*(?:prev|next)\s*(?:\)\s*)*,"
)


def violations(source: str, *, tunnel=True):
    # Filter by name alone. Comments can separate a member from its operator.
    if not OBSOLETE_CANDIDATE.search(source) and not (
        tunnel and (TUNNEL_CANDIDATE.search(source) or PRIVATE_HEADER.search(source))
    ):
        return
    masked = mask_source(source)
    for match in OBSOLETE_REFERENCE.finditer(masked):
        yield line_of(masked, match.start(match.lastindex)), match.group(match.lastindex)
    if not tunnel:
        return
    # Header names can be quoted. Check the original spelling, but only
    # for a real directive outside comments and string literals.
    for match in PRIVATE_HEADER.finditer(source):
        if masked[match.start(1)] == "#":
            yield line_of(masked, match.start(1)), match.group(2)
    for match in CALLBACK_FIELD.finditer(masked):
        if not HANDLER_ASSIGNMENT.match(masked, match.end()):
            yield line_of(masked, match.start(1)), match.group(1)
    for match in CORE_DISPATCH.finditer(masked):
        yield line_of(masked, match.start(match.lastindex)), match.group(match.lastindex)
    for match in NEIGHBOR_OWNER.finditer(masked):
        yield line_of(masked, match.start()), match.group(1)


def check_examples():
    # Packet bypass and unpublished rollback are both legal. Each line
    # owns its dispatch slots even when two lines use the same path.
    examples = [
        ("self->fnInitU = receive;\nself->fnFinishD = finish;", []),
        ("self->onRetryUpstream = write; t->onRetryDownstream = produce;", []),
        ("t->fnPacketPauseD = packetPause; t->fnPacketResumeU = packetResume;", []),
        ("t->onRetryUpstream(t, l);", [(1, "onRetryUpstream")]),
        ("save(t-> /* hook */\n onRetryDownstream);", [(2, "onRetryDownstream")]),
        ("if (t.onRetryDownstream == NULL) return;", [(1, "onRetryDownstream")]),
        ("(*t).fnPacketPauseU(t, l);", [(1, "fnPacketPauseU")]),
        ("t->onRetryDownstream = peer->onRetryDownstream;", [(1, "onRetryDownstream")]),
        ("s->flow->wire_paused = true; muxChildFlowSync(t, child, s->flow, open, stopped, d);", []),
        ("save(wakeProgress);", [(1, "wakeProgress")]),
        ("wakeProgress(flow);", [(1, "wakeProgress")]),
        ("save(&checkProgress);", [(1, "checkProgress")]),
        ("tunnel_dispatch_frame_t *frame = worker->dispatch.active;",
         [(1, "tunnel_dispatch_frame_t"), (1, "active")]),
        ("getCurrentWorker()->dispatch.active->parent;", [(1, "active")]),
        ("save((getCurrentWorker()->dispatch).active);", [(1, "active")]),
        ("if (state->active) pump();", []),
        ("save(&currentFrame);", [(1, "currentFrame")]),
        ("if (tunnelRetryPending(self, line, up)) tunnelCancelRetry(self, line, up);", []),
        ("tunnelCancelUpstreamRetry(t, l); tunnelCancelDownstreamRetry(ls->owner, ls->line);", []),
        ("tunnelCancelRetry(\n ((ctx->self)-> /* neighbor */ prev), line, up);", [(1, "tunnelCancelRetry")]),
        ("tunnelCancelUpstreamRetry(t->next, l);", [(1, "tunnelCancelUpstreamRetry")]),
        ("tunnelCancelDownstreamRetry((*t).prev, l);", [(1, "tunnelCancelDownstreamRetry")]),
        ("if (tunnelRetryPending(owners[i]->next, line, up)) return;", [(1, "tunnelRetryPending")]),
        ("dispatchFlowPressure(t, l, true); save(dispatchFlowWait);",
         [(1, "dispatchFlowPressure"), (1, "dispatchFlowWait")]),
        ("tunnel_dispatch_entry_t *entry = dispatchFirstEvent(l);",
         [(1, "tunnel_dispatch_entry_t"), (1, "dispatchFirstEvent")]),
        ("dispatchAbort(l);", [(1, "dispatchAbort")]),
        ('#include "net/tunnel_input_internal.h"', [(1, "tunnel_input_internal.h")]),
        ("dispatchInputAcquire(l, up, cost);", [(1, "dispatchInputAcquire")]),
        ("tunnelInput(t->next, l, up);", [(1, "tunnelInput")]),
        ("tunnelResumeInput(ls->owner->prev, l, true);", [(1, "tunnelResumeInput")]),
        ("tunnelYieldInput(t, l, up); return kInputBlocked;", []),
        ("tunnelInputHasItem(t, l, up); inputForward(input);", []),
        ("tunnelFailLine(self, l);", []),
        ("tunnel_flow_state_t *x = slotFlow(l, t, d);", [(1, "tunnel_flow_state_t"), (1, "slotFlow")]),
        ("dispatchSetInputGate(l, t, d, kInputHold, true);", [(1, "dispatchSetInputGate"), (1, "kInputHold")]),
        ("if (slot->gates & kInputReplay) return;", [(1, "kInputReplay")]),
        ("flow_override_t mode = kFlowExplicitRepeats;", [(1, "flow_override_t"), (1, "kFlowExplicitRepeats")]),
        ("tunnelProduce(lineNeighbor(l, t, up), l, up);", [(1, "lineNeighbor")]),
        ('#include "net/tunnel_flow.h"', []),
        ('#include "net/tunnel_flow_internal.h"', [(1, "tunnel_flow_internal.h")]),
        ('/*\n#include <tunnel_dispatch_internal.h>\n*/', []),
        ("flowWorker(l); ensureFlow(l, t, d);", [(1, "flowWorker"), (1, "ensureFlow")]),
        ("if (tunnelDefaultPressurePair(t, up)) return;", [(1, "tunnelDefaultPressurePair")]),
        ("tunnelDecide(t, l, up, kTunnelDecisionManaged, false, &w, run, arg);", [(1, "tunnelDecide"), (1, "kTunnelDecisionManaged")]),
        ("list_empty(&line->directions[up].producers);", [(1, "producers")]),
        ("state->producers = NULL; dispatchUpdateProducerLimits(l, d);", [(1, "dispatchUpdateProducerLimits")]),
        ('log("t->flow[true].onResume"); /* dispatchFlowRetire(); wakeProgress(); */', []),
        ('/* tunnelCancelRetry(t->prev, l, up) */ log("save(&t->flow)"); // hooks.onPressure = copy', []),
        ('#include "net/tunnel_flow_advanced.h"', []),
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
        ("tunnelNextUpstreamPayload(t, l, buf); tunnelBlockDownstreamPayload(t, l);", [(1, "tunnelBlockDownstreamPayload")]),
        ("t->onProtocolProgress = resumeJob;", []),
        ("t->onProtocolProgress(t, l);", [(1, "onProtocolProgress")]),
        ("tunnelNotifyDelivery(t->next, l, up, false);", [(1, "tunnelNotifyDelivery")]),
        ("list_empty(&line->progress_slots);", [(1, "progress_slots")]),
        ("tunnelNextUpstreamPayload(t->prev, l, buf);", [(1, "tunnelNextUpstreamPayload")]),
        ("tunnelPacketPrevDownstreamPause(\n self-> /* neighbor */ next, l);",
         [(1, "tunnelPacketPrevDownstreamPause")]),
        ("tunnelSubmitPayload((ls->t->prev), l, true, buf, NULL, NULL);", [(1, "tunnelSubmitPayload")]),
        ("tunnelSelectUpstreamInit(t->next, l, entry);", [(1, "tunnelSelectUpstreamInit")]),
        ("tunnelHoldUpstreamInput(t->prev, l);", [(1, "tunnelHoldUpstreamInput")]),
        ("tunnelHoldPressure(t->prev, l, true);", [(1, "tunnelHoldPressure")]),
        ("tunnelReleaseInputThen((ls->t->next), l, d, done);", [(1, "tunnelReleaseInputThen")]),
        ("tunnelWriteDrain(t->next, l, up);", [(1, "tunnelWriteDrain")]),
        ("tunnelYieldWriter(ls->t->prev, l, up);", [(1, "tunnelYieldWriter")]),
        ("tunnelYieldDownstreamProducer(t->prev, l);", [(1, "tunnelYieldDownstreamProducer")]),
        ("tunnelProduce(ls->t->next, l, true);", [(1, "tunnelProduce")]),
        ("tunnelRequireControlInput(t, l, false, true); tunnelReleaseInputThen(ls->t, ls->line, d, done);", []),
        ("tunnelRequireControlInput((t->next), l, d, true);", [(1, "tunnelRequireControlInput")]),
        ("tunnelReleaseStartupInputThen(t->prev, l, done);", [(1, "tunnelReleaseStartupInputThen")]),
        ("tunnelStartupHold(t, l); tunnelStartupOpen(t->prev, l, true);", [(1, "tunnelStartupOpen")]),
        ("tunnelCloseFrom(t->next, l);", [(1, "tunnelCloseFrom")]),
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
        ("lineDispatchSlotOffset(n); lineStateOffset(n);", [(1, "lineDispatchSlotOffset"), (1, "lineStateOffset")]),
        ("line_dispatch_slot_t *x = dispatchSlot(l, t);", [(1, "line_dispatch_slot_t"), (1, "dispatchSlot")]),
        ("line->slot_bytes = 0;", [(1, "slot_bytes")]),
        ("bindDispatchSlot(l, t);", [(1, "bindDispatchSlot")]),
        ("resetDispatchSlot(x); resetIdlePacketSlot(l, x);", [(1, "resetDispatchSlot"), (1, "resetIdlePacketSlot")]),
    ]
    # Apply the same obsolete-name checks to runtime and fixture code.
    shared = [
        ("t->onRetryUpstream = tunnelCancelDownstreamWriter;", [(1, "tunnelCancelDownstreamWriter")]),
        ("t->onRetryUpstream = tunnelCancelDownstreamRetry;", []),
        ("if (tunnelWriterPending(t, l, up)) return;", [(1, "tunnelWriterPending")]),
        ("save(&\n tunnelResumeOperation);", [(2, "tunnelResumeOperation")]),
        ("tunnel_resume_operation_t op = kTunnelResumeNone;",
         [(1, "tunnel_resume_operation_t"), (1, "kTunnelResumeNone")]),
        ("case kTunnelResumeProducer:\ncase kTunnelResumeWriter:",
         [(1, "kTunnelResumeProducer"), (2, "kTunnelResumeWriter")]),
        ('log("tunnelResumeOperation"); /* tunnelCancelProducer */ // tunnelWriterPending', []),
        ("my_tunnelWriterPending = true; tunnelCancelWriterJob(t, line);", []),
    ]
    for name in ("payloadAdmissionU", "payloadAdmissionD", "tunnelWakePayload", "tunnel_payload_admission_t",
                 "tunnel_payload_plan_t", "tunnel_readiness_t", "kPayloadReady", "kPayloadBlocked", "kPayloadImpossible",
                 "tunnel_feedback_wait_t", "tunnel_decision_kind_t", "tunnelAfterLinkedPayloadFor",
                 "tunnelContinueProducer", "tunnelInputBlocked", "tunnelUnblockUpstreamPayload", "tunnelManageInput", "tunnelManageRelayInput", "tunnelRelayInput", "tunnelPressurePending",
                 "kTunnelDecisionPressure", "tunnel_flow_hooks_t", "tunnel_flow_mode_t", "TunnelPressureFn",
                 "fnPauseU", "fnResumeD", "tunnelNextUpstreamPause", "tunnelDownstreamResume", "tunnelResumePending"):
        shared.append((f"save({name});", [(1, name)]))
    for role in ("Producer", "Writer", "Resume"):
        for direction in ("", "Upstream", "Downstream"):
            helper = f"tunnelCancel{direction}{role}"
            shared.append((f"save(\n &{helper});", [(2, helper)]))
    # Old member spellings are forbidden even as registration targets.
    # A local function with the same name can still be registered.
    for suffix in ("Produce", "Writable", "Resume", "Pressure"):
        field = "on" + suffix
        shared.extend([
            (f"t->flow[up].{field} = run;", [(1, field)]),
            (f"hooks->{field}(t, l);", [(1, field)]),
            (f"tunnel_t h = {{.{field} = run}};", [(1, field)]),
            (f"TunnelProgressFn {field};", [(1, field)]),
            (f"TunnelProgressFn onRetryUpstream, {field};", [(1, field)]),
            (f"#define {field} onRetryUpstream", [(1, field)]),
            (f"TunnelProgressFn {field}(void) {{ return write; }}", []),
            (f"void {field}(void); {field}(); t->onRetryUpstream = {field};", []),
            (f'log("hooks->{field}"); /* self->flow[true].{field} = handler; */', []),
        ])
    for tunnel, cases in ((True, examples + shared), (False, shared)):
        for source, expected in cases:
            found = list(violations(source, tunnel=tunnel))
            if found != expected:
                yield f"Policy example ({tunnel=}) {source!r} gave {found!r}, expected {expected!r}"


def main() -> int:
    failures = list(check_examples())
    paths = (path for root in ("tunnels", "ww", "tests") for path in sorted((ROOT / root).rglob("*")))
    for path in paths:
        if path.suffix not in {".c", ".h"} or not path.is_file():
            continue
        # Some bundled lwIP headers have non-UTF-8 comments. Keep their line
        # boundaries and scan the C identifiers in those files as well.
        source = path.read_text(encoding="utf-8", errors="replace")
        for line, field in violations(source, tunnel=path.relative_to(ROOT).parts[0] == "tunnels"):
            if re.fullmatch(OWNER_HELPER, field):
                failures.append(
                    f"{path.relative_to(ROOT)}:{line}: {field} uses a neighbor as the owner. "
                    "Pass the tunnel that owns the operation."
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
