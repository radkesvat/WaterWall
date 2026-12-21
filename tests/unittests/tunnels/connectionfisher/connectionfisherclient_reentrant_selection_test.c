/*
 * waterwall.connectionfisherclient_reentrant_selection_unit
 *
 * Drive a real three-candidate race. Observe creator references, queued
 * startup, reciprocal loss, protocol and transport pressure, late replies
 * and independent settlement after the application has closed.
 */
#include "ConnectionFisherClient/interface.h"
#include "ConnectionFisherClient/structure.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "tunnel_dispatch.h"

enum
{
    kCandidates = 3,
    kWinner     = 0,
    kLoser      = 1,
    kSibling    = 2,
};

typedef struct race_s
{
    twf_worker_env_t env;
    node_t           descriptor;
    tunnel_t        *owner, *client, *next;
    tunnel_chain_t  *chain;
    line_t          *main, *child[kCandidates];
    unsigned         inits, probes, child_finish[kCandidates], main_finish, est;
    unsigned         pause, resume, peer_pause, peer_resume, pressure_action, pressure_burst;
    unsigned         deadline_refusal;
    bool             est_on_init, block_probes, answer, send_on_est, close_on_est, refuse_every_init;
    bool             sibling_close, sibling_entered, close_winner, fatal_reply;
    bool             pressure_on_write, echo_response, close_on_write, inject_input;
    char             sent[32], received[32];
    size_t           sent_count, received_count;
} race_t;

static race_t f;

wtimer_t *__real_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms);
wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms);
wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms)
{
    /* Detached drains arm the remaining interval, which can be shorter
     * than the full timeout by the time the loop is sampled. */
    if (f.deadline_refusal == kCloseDrainTimeoutMs || f.deadline_refusal == delay_ms)
        return NULL;
    return __real_wtimerAddDeadline(loop, callback, delay_ms);
}

static connectionfisherclient_worker_t *inventory(void)
{
    connectionfisherclient_tstate_t *ts = tunnelGetState(f.client);
    return &ts->workers[0];
}

static connectionfisherclient_lstate_t *state(line_t *line)
{
    return lineGetState(line, f.client);
}

static sbuf_t *bytes(const char *text)
{
    sbuf_t *buf = bufferpoolGetSmallBuffer(f.env.pool);
    sbufAppendBytesInPlace(buf, text, (uint32_t) stringLength(text));
    return buf;
}

static void reply(line_t *line, const char *text)
{
    tunnelPrevDownstreamPayload(f.next, line, bytes(text));
}

static void sendInput(const char *text)
{
    tunnelNextUpstreamPayload(f.owner, f.main, bytes(text));
}

static void nextInit(tunnel_t *t, line_t *line)
{
    twfRequire(f.inits < kCandidates && line != f.main, "unexpected candidate Init");
    const unsigned i = f.inits++;
    f.child[i]       = line;
    lineRef(line);
    connectionfisherclient_lstate_t *ls = state(line);
    twfRequire(ls->role == kConnectionFisherClientRoleChild && ls->child_slot == i &&
                   addresscontextGetTransportOffer(lineGetDestinationAddressContext(line)) ==
                       kAddressContextTransportTcp,
               "candidate Init lost prepared context");
    if (f.deadline_refusal)
    {
        twfRequire(ls->main_line == NULL && ! lineCanStartWork(line, f.client),
                   "refused timer left the carrier associated or reopened admission");
    }
    else
    {
        connectionfisherclient_lstate_t *main_ls = state(f.main);
        twfRequire(ls->main_line == f.main && main_ls->open_child_count == kCandidates,
                   "first Init saw a partially published group");
        for (unsigned j = 0; j < kCandidates; ++j)
        {
            line_t *child = main_ls->child_lines[j];
            twfRequire(child != NULL && state(child)->main_line == f.main && state(child)->child_slot == j,
                       "candidate backlink missing during Init");
        }
    }
    if (f.block_probes)
        tunnelBlockUpstreamPayload(t, line);
    if (f.refuse_every_init)
        tunnelCloseFrom(t, line, NULL);
    else if (f.est_on_init)
        tunnelPrevDownstreamEst(t, line);
}

static unsigned candidateIndex(line_t *line)
{
    for (unsigned i = 0; i < kCandidates; ++i)
        if (f.child[i] == line)
            return i;
    twfRequire(false, "unknown candidate");
    return 0;
}

static void nextFinish(tunnel_t *t, line_t *line)
{
    const unsigned i = candidateIndex(line);
    twfRequire(++f.child_finish[i] == 1 && ! lineTunnelIsAttached(line, f.client), "duplicate Finish or live sender");
    if (i != kLoser || ! f.sibling_close)
        return;

    f.sibling_entered = true;
    if (f.fatal_reply)
        twfRequire(f.child_finish[kWinner] == 0 && f.child_finish[kSibling] == 0,
                   "failed candidate did not receive Finish first");
    line_t *target = f.child[f.close_winner ? kWinner : kSibling];
    if (! f.close_winner)
    {
        twfRequire(state(target)->main_line == NULL, "losing candidate remained selectable");
        reply(target, "FISH!Z");
    }
    tunnelCloseFrom(t, target, NULL);
    twfRequire(lineIsAlive(target) && ! lineCanStartWork(target, t) && f.received_count == 0,
               "cross-line loss interrupted Finish or revived a loser");
}

static void append(sbuf_t *buf, char *out, size_t *used)
{
    const uint32_t size = sbufGetLength(buf);
    twfRequire(*used + size < sizeof(f.sent), "fixture output overflow");
    memoryCopy(out + *used, sbufGetRawPtr(buf), size);
    *used += size;
}

static void nextPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    if (f.probes < kCandidates)
    {
        twfRequire(line == f.child[f.probes] && sbufGetLength(buf) == 5 &&
                       memoryCompare(sbufGetRawPtr(buf), "FISH?", 5) == 0,
                   "probe lost its Init or waited for Est");
        ++f.probes;
        lineReuseBuffer(line, buf);
        if (f.answer)
            reply(line, candidateIndex(line) == kWinner ? "FISH!X" : "FISH!Z");
        return;
    }
    twfRequire(line == f.child[kWinner] && f.child_finish[kWinner] == 0,
               "application input reached a loser or retired carrier");
    append(buf, f.sent, &f.sent_count);
    lineReuseBuffer(line, buf);
    if (f.close_on_write)
    {
        tunnelCloseFrom(t, line, NULL);
        return;
    }
    if (f.echo_response)
        reply(line, "Y");
    if (f.inject_input)
    {
        f.inject_input = false;
        sendInput("C");
    }
    if (f.pressure_on_write)
    {
        f.pressure_on_write = false;
        for (unsigned i = 0; i < f.pressure_burst; ++i)
            tunnelPrevDownstreamResume(t, line);
        tunnelPrevDownstreamPause(t, line);
    }
}

static void nextPause(tunnel_t *t, line_t *line)
{
    discard t;
    twfRequire(line == f.child[kWinner] && state(line)->child_handshake_complete, "reply pressure blocked a probe");
    ++f.peer_pause;
}

static void nextResume(tunnel_t *t, line_t *line)
{
    discard t;
    twfRequire(line == f.child[kWinner], "reply Resume reached a loser");
    ++f.peer_resume;
}

static void ownerEst(tunnel_t *t, line_t *line)
{
    twfRequire(line == f.main && ++f.est == 1, "duplicate or wrong main Est");
    if (f.close_on_est)
        tunnelCloseFrom(t, line, NULL);
    else if (f.send_on_est)
        sendInput("A");
}

static void ownerPayload(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    discard t;
    twfRequire(line == f.main && ! f.main_finish, "reply reached wrong line or retired owner");
    append(buf, f.received, &f.received_count);
    lineReuseBuffer(line, buf);
}

static void ownerFinish(tunnel_t *t, line_t *line)
{
    discard t;
    twfRequire(line == f.main && ++f.main_finish == 1, "wrong or duplicate main Finish");
}

static void ownerPause(tunnel_t *t, line_t *line)
{
    ++f.pause;
    twfRequire(line == f.main && state(line)->pause_sent_to_prev, "source Pause preceded protocol hold");
    if (f.pressure_action == 1)
    {
        f.pressure_action = 0;
        twfRequire(bufferqueueGetEntryCount(&state(line)->pending_up) == 1, "Pause preceded admission");
        sendInput("B");
        tunnelPrevDownstreamResume(f.next, f.child[kWinner]);
    }
    else if (f.pressure_action == 2)
        tunnelCloseFrom(t, line, NULL);
}

static void ownerResume(tunnel_t *t, line_t *line)
{
    ++f.resume;
    twfRequire(line == f.main && ! state(line)->pause_sent_to_prev &&
                   bufferqueueGetEntryCount(&state(line)->pending_up) == 0,
               "source Resume preceded independent backlog settlement");
    if (f.pressure_action == 3)
    {
        f.pressure_action = 0;
        sendInput("C");
        tunnelPrevDownstreamPause(f.next, f.child[kWinner]);
    }
    else if (f.pressure_action == 4)
        tunnelCloseFrom(t, line, NULL);
}

static void setup(void)
{
    memoryZero(&f, sizeof(f));
    twfWorkerEnvSetup(&f.env, 8192, 0);
    f.descriptor                    = nodeConnectionFisherClientGet();
    f.descriptor.node_settings_json = cJSON_Parse("{\"simultaneous-tries-perline\":3}");
    f.client                        = connectionfisherclientTunnelCreate(&f.descriptor);
    f.owner                         = tunnelCreate(NULL, 0, 0);
    f.next                          = tunnelCreate(NULL, 0, 0);
    twfRequire(f.client && f.owner && f.next, "could not construct race");
    f.owner->fnEstD     = ownerEst;
    f.owner->fnPayloadD = ownerPayload;
    f.owner->fnFinishD  = ownerFinish;
    f.owner->fnPauseD   = ownerPause;
    f.owner->fnResumeD  = ownerResume;
    f.next->fnInitU     = nextInit;
    f.next->fnPayloadU  = nextPayload;
    f.next->fnFinishU   = nextFinish;
    f.next->fnPauseU    = nextPause;
    f.next->fnResumeU   = nextResume;
    tunnelBind(f.owner, f.client);
    tunnelBind(f.client, f.next);
    tunnel_t *path[] = {f.owner, f.client, f.next};
    f.chain          = twfChainCreate(path, ARRAY_SIZE(path), false);
    f.main           = twfObservedLine(f.owner);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.main), kAddressContextTransportBoth);
}

static void start(void)
{
    tunnelNextUpstreamInit(f.owner, f.main);
    twfRequire(f.inits == kCandidates && f.probes == (f.refuse_every_init ? 0U : kCandidates),
               "candidate Init, probe or refusal was lost");
}

static void turn(void)
{
    discard wloopProcessEvents(f.env.loop, 0);
}

static void stopWorker(void)
{
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    discard                       wloopCloseNormalAdmission(f.env.loop);
    wloopBeginQuiesce(f.env.loop);
    f.client->onWorkerQuiesce(f.client, 0, context);
    wloopQuiesceNormalWork(f.env.loop);
    f.client->onWorkerStop(f.client, 0, context);
}

static void teardown(void)
{
    if (lineIsAlive(f.main))
        tunnelCloseFrom(f.owner, f.main, NULL);
    twfRequire(inventory()->mains == NULL && inventory()->drains == NULL && f.env.loop->ntimers == 0,
               "worker retained a race, timer or drain");
    twfReleaseObservedLine(f.main);
    for (unsigned i = 0; i < kCandidates; ++i)
        if (f.child[i] != NULL)
            twfReleaseObservedLine(f.child[i]);
    twfChainDestroy(f.chain);
    tunnelDestroy(f.next);
    tunnelDestroy(f.client);
    tunnelDestroy(f.owner);
    cJSON_Delete(f.descriptor.node_settings_json);
    memoryFree(f.descriptor.type);
    twfWorkerEnvTeardown(&f.env);
}

static void testReciprocalClose(void)
{
    twfSetCase("Fisher sibling loss and late response during selection, main close and fatal reply");
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        setup();
        start();
        f.sibling_close = true;
        f.fatal_reply   = mode == 2;
        f.close_winner  = mode == 3;
        if (mode == 1)
            tunnelCloseFrom(f.owner, f.main, NULL);
        else if (f.fatal_reply)
            reply(f.child[kLoser], "FISH?");
        else
            reply(f.child[kWinner], "FISH!");
        twfRequire(f.sibling_entered && ! lineIsAlive(f.child[kLoser]) && ! lineIsAlive(f.child[kSibling]) &&
                       f.child_finish[kLoser] == 1 && f.received_count == 0,
                   "cross-line closure stranded or reselected a loser");
        if (mode == 0)
            twfRequire(lineCanStartWork(f.main, f.client) && state(f.main)->selected_child == f.child[kWinner] &&
                           state(f.main)->open_child_count == 1,
                       "sibling closure displaced the winner");
        else
            twfRequire(! lineIsAlive(f.main) && ! lineIsAlive(f.child[kWinner]) && f.main_finish == (mode != 1),
                       "terminal loss missed its owner or reflected Finish");
        teardown();
    }
}

static void testStartup(void)
{
    twfSetCase("Fisher maps Est from candidate Init to the application once");
    for (unsigned close = 0; close < 2; ++close)
    {
        setup();
        f.est_on_init  = true;
        f.answer       = true;
        f.send_on_est  = true;
        f.close_on_est = close != 0;
        start();
        turn();
        twfRequire(f.est == 1 && f.env.loop->ntimers == 0 && f.main_finish == 0,
                   "selection retained a timer, lost Est or reflected Finish");
        if (close)
            twfRequire(! lineIsAlive(f.main) && f.sent_count == 0 && f.received_count == 0,
                       "owner close during Est admitted later application output");
        else
            twfRequire(state(f.main)->selected_child == f.child[kWinner] && stringCompare(f.sent, "A") == 0 &&
                           stringCompare(f.received, "X") == 0,
                       "earliest valid response lost or a late reply changed the winner");
        teardown();
    }
}

static void queueWinnerThenLoserEst(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    // Both events wait for this frame. Selection detaches the loser before its Est arrives.
    reply(f.child[kWinner], "FISH!X");
    tunnelPrevDownstreamEst(f.next, f.child[kLoser]);
}

static void testSelectionBeforeEst(void)
{
    twfSetCase("Fisher forwards data before Est and ignores a detached candidate's queued Est");
    setup();
    start();
    sendInput("A");
    f.owner->fnPauseU = queueWinnerThenLoserEst;
    tunnelUpstreamPause(f.owner, f.main);
    turn();
    twfRequire(! f.est && state(f.main)->selected_child == f.child[kWinner] && stringCompare(f.sent, "A") == 0 &&
                   stringCompare(f.received, "X") == 0,
               "selection or a detached candidate fabricated Est, or missing Est blocked application bytes");
    tunnelPrevDownstreamEst(f.next, f.child[kWinner]);
    tunnelPrevDownstreamEst(f.next, f.child[kWinner]);
    twfRequire(f.est == 1, "the selected child's late Est did not reach the application exactly once");
    teardown();
}

static void testBlockedProbes(void)
{
    twfSetCase("Fisher reports Est while the transport holds all probes");
    setup();
    f.block_probes = true;
    f.est_on_init  = true;
    tunnelNextUpstreamInit(f.owner, f.main);
    twfRequire(f.inits == kCandidates && f.probes == 0 && f.est == 1 && ! state(f.main)->selected_child,
               "blocked probe delayed transport Est or selected a child");
    for (unsigned i = 0; i < kCandidates; ++i)
        tunnelUnblockUpstreamPayload(f.next, f.child[i]);
    turn();
    twfRequire(f.probes == kCandidates && f.est == 1, "unblocking probes lost input or repeated Est");
    teardown();
}

static void testFailureAndStop(void)
{
    twfSetCase("Fisher all candidates lost, timer refusal, expiry and Stop before selection");
    for (unsigned mode = 0; mode < 4; ++mode)
    {
        setup();
        f.refuse_every_init = mode == 0;
        if (mode == 1)
            f.deadline_refusal = kConnectionFisherTimeoutMs;
        start();
        if (mode == 2)
        {
            twfRequire(wtimerReset(state(f.main)->selection_timer, 1), "could not advance selection timeout");
            for (unsigned i = 0; i < 4 && lineIsAlive(f.main); ++i)
                discard wloopProcessEvents(f.env.loop, 10);
        }
        else if (mode == 3)
            stopWorker();
        twfRequire(! lineIsAlive(f.main) && f.main_finish == 1, "failed group retained main or lost owner Finish");
        for (unsigned i = 0; i < kCandidates; ++i)
            twfRequire(! lineIsAlive(f.child[i]) && f.child_finish[i] == (mode != 0),
                       "candidate loss reflected or dropped Finish");
        teardown();
    }

    setup();
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.main), IP_PROTO_UDP);
    tunnelNextUpstreamInit(f.owner, f.main);
    twfRequire(f.inits == 0 && f.main_finish == 1 && ! lineIsAlive(f.main), "UDP offer started a TCP race");
    teardown();
}

enum
{
    kStartupFeedback = 4097
};

static void startBehindFeedback(tunnel_t *t, line_t *line)
{
    for (unsigned i = 0; i < kStartupFeedback; ++i)
        tunnelDownstreamResume(t, line);
    tunnelNextUpstreamInit(t, line);
    for (unsigned i = 0; i < kCandidates; ++i)
    {
        line_t *child = state(line)->child_lines[i];
        twfRequire(lineCanStartWork(child, f.client) && ! lineTunnelIsAttached(child, f.next) &&
                       lineRunnableEventCount(child) == 2,
                   "backlogged candidate lost its queued Init or probe");
    }
}

static void consumeFiller(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    ++f.resume;
}

static void testBackloggedInit(void)
{
    twfSetCase("Fisher preserves candidate Init, probe and Est behind earlier feedback");
    setup();
    f.est_on_init      = true;
    f.owner->fnPauseU  = startBehindFeedback;
    f.owner->fnResumeD = consumeFiller;
    tunnelUpstreamPause(f.owner, f.main);
    twfRequire(f.resume == kTunnelDispatchQuantum && f.inits == 0 && f.probes == 0 && f.est == 0,
               "candidate Init or Est overtook earlier feedback");
    for (unsigned i = 0; i <= (kStartupFeedback + 3 * kCandidates + 1) / kTunnelDispatchQuantum; ++i)
        turn();
    twfRequire(f.inits == kCandidates && f.probes == kCandidates && ! f.main_finish && f.resume == kStartupFeedback &&
                   f.est == 1 && ! state(f.main)->selected_child,
               "backlogged race lost feedback, candidate Init, probe or early Est");
    teardown();
}

static void queueWinnerAndClose(tunnel_t *t, line_t *line)
{
    reply(f.child[kWinner], "FISH!X");
    tunnelCloseFrom(t, line, NULL);
}

static void testOwnerLossAgainstReply(void)
{
    twfSetCase("Fisher owner loss and queued winning response never revive the group");
    for (unsigned upstream = 0; upstream < 2; ++upstream)
    {
        setup();
        start();
        if (upstream)
        {
            f.owner->fnPauseU = queueWinnerAndClose;
            tunnelUpstreamPause(f.owner, f.main);
        }
        else
        {
            f.owner->fnPauseD = queueWinnerAndClose;
            tunnelDownstreamPause(f.owner, f.main);
        }
        twfRequire(! lineIsAlive(f.main) && f.main_finish == 0 && f.received_count == 0 &&
                       f.child_finish[kWinner] == 1 && f.child_finish[kLoser] == 1 && f.child_finish[kSibling] == 1,
                   "queued close resurrected a winner or delivered to a retired owner");
        teardown();
    }
}

static void testPressureAndOrdering(void)
{
    twfSetCase("Fisher early Est, coalesced body, nested Pause and application backlog order");
    setup();
    start();
    f.send_on_est = true;
    tunnelPrevDownstreamEst(f.next, f.child[kLoser]);
    twfRequire(f.est == 1, "an associated candidate's Est waited for selection");
    tunnelPrevDownstreamEst(f.next, f.child[kWinner]);
    twfRequire(f.est == 1 && f.sent_count == 0 && ! state(f.main)->selected_child,
               "transport Est waited for selection or let application data through");
    tunnelPrevDownstreamPause(f.next, f.child[kWinner]);
    tunnelNextUpstreamPause(f.owner, f.main);
    twfRequire(f.peer_pause == 0, "source reply pressure stalled probe exchange");
    reply(f.child[kWinner], "FISH!X");
    sendInput("B");
    turn();
    twfRequire(f.sent_count == 0 && f.pause == 1 && f.resume == 0 && f.peer_pause == 1,
               "selection ignored one side of pressure");
    tunnelNextUpstreamResume(f.owner, f.main);
    twfRequire(f.peer_resume == 1, "reply Resume missed the selected carrier");
    f.pressure_on_write = f.inject_input = f.echo_response = true;
    tunnelPrevDownstreamResume(f.next, f.child[kWinner]);
    turn();
    twfRequire(stringCompare(f.sent, "A") == 0 && stringCompare(f.received, "XY") == 0 && f.pause == 1 && f.resume == 0,
               "independent replay passed a Pause or displaced the coalesced body");
    tunnelPrevDownstreamResume(f.next, f.child[kWinner]);
    turn();
    twfRequire(stringCompare(f.sent, "ABC") == 0 && f.pause == 1 && f.resume == 1,
               "nested application bytes overtook backlog or released pressure twice");
    teardown();
}

static void testPressureReentry(void)
{
    twfSetCase("Fisher source Pause and Resume callbacks can append, apply pressure or close");
    for (unsigned close = 0; close < 3; ++close)
    {
        setup();
        start();
        f.send_on_est     = true;
        f.pressure_action = close == 1 ? 2 : 1;
        tunnelPrevDownstreamEst(f.next, f.child[kWinner]);
        twfRequire(f.sent_count == 0 && f.pause == 1 && f.resume == 0,
                   "preselection Resume released application pressure");
        if (close != 1)
        {
            f.pressure_action = close == 2 ? 4 : 3;
            reply(f.child[kWinner], "FISH!");
            turn();
            if (close == 2)
                twfRequire(stringCompare(f.sent, "AB") == 0 && f.resume == 1,
                           "source Finish during Resume displaced older writes");
            else
            {
                twfRequire(stringCompare(f.sent, "ABC") == 0 && f.pause == 2 && f.resume == 1,
                           "Resume reentry lost FIFO or skipped transport pressure");
                tunnelPrevDownstreamResume(f.next, f.child[kWinner]);
                turn();
                twfRequire(f.resume == 2, "remaining transport hold never released");
            }
        }
        if (close)
            twfRequire(! lineIsAlive(f.main) && ! lineIsAlive(f.child[kWinner]) && f.main_finish == 0,
                       "source close retained or reflected a candidate");
        teardown();
    }
}

static void testBlockedWinner(void)
{
    twfSetCase("Fisher parks replay while the winner holds a delivery without sending Pause");
    for (unsigned count = 1; count <= 2; ++count)
    {
        setup();
        start();
        sendInput("A");
        if (count == 2)
            sendInput("B");
        line_t *winner = f.child[kWinner];
        reply(winner, "FISH!");
        tunnelBlockUpstreamPayload(f.next, winner);
        turn();
        turn();
        twfRequire(tunnelPayloadPending(winner, true) && ! tunnelDispatchHasRunnableEntries(winner) &&
                       ! wloopDeferPending(&state(winner)->wake) && f.resume == 0 && f.sent_count == 0 &&
                       bufferqueueGetEntryCount(&state(f.main)->pending_up) == count - 1,
                   "blocked handoff resumed the source, popped a suffix or polled");
        tunnelUnblockUpstreamPayload(f.next, winner);
        turn();
        twfRequire(f.resume == 1 && stringCompare(f.sent, count == 1 ? "A" : "AB") == 0,
                   "winner failed to restart when the parked delivery settled");
        teardown();
    }
}

static void testDetachedParkedWinner(void)
{
    twfSetCase("Fisher retains its parked final upload across an orderly source Finish");
    setup();
    start();
    sendInput("A");
    line_t *winner = f.child[kWinner];
    reply(winner, "FISH!");
    tunnelBlockUpstreamPayload(f.next, winner);
    turn();
    tunnelCloseFrom(f.owner, f.main, NULL);
    turn();
    twfRequire(! lineIsAlive(f.main) && lineIsAlive(winner) && inventory()->drains && ! f.sent_count &&
                   tunnelPayloadPending(winner, true),
               "detachment dropped the parked handoff or retained the source");
    tunnelUnblockUpstreamPayload(f.next, winner);
    turn();
    twfRequire(! lineIsAlive(winner) && f.child_finish[kWinner] == 1 && stringCompare(f.sent, "A") == 0,
               "detached winner closed before its final handoff");
    teardown();
}

static void testFinalWriteFeedback(void)
{
    twfSetCase("Fisher final write waits for queued pressure before Resume");
    for (unsigned i = kTunnelDispatchQuantum - 1; i <= kTunnelDispatchQuantum + 1; ++i)
    {
        setup();
        start();
        sendInput("A");
        f.pressure_burst    = i;
        f.pressure_on_write = true;
        reply(f.child[kWinner], "FISH!");
        turn();
        twfRequire(f.resume == 0 && f.pause == 1 && f.sent_count == 1,
                   "final write released source while transport feedback was pending");
        turn();
        twfRequire(f.resume == 0 && state(f.child[kWinner])->pause_from_next,
                   "transport Pause did not preserve the source hold");
        tunnelPrevDownstreamResume(f.next, f.child[kWinner]);
        turn();
        twfRequire(f.resume == 1 && f.sent_count == 1, "final Resume waited for new input");
        teardown();
    }
}

static void testPendingBudget(void)
{
    twfSetCase("Fisher early input uses an inclusive 2 MiB bound");
    setup();
    start();
    sbuf_t *buf = bufferpoolGetBestFit(f.env.pool, kConnectionFisherMaxPendingUpBytes, 0);
    sbufSetLength(buf, kConnectionFisherMaxPendingUpBytes);
    memoryZero(sbufGetMutablePtr(buf), kConnectionFisherMaxPendingUpBytes);
    tunnelNextUpstreamPayload(f.owner, f.main, buf);
    sendInput("");
    twfRequire(lineIsAlive(f.main) && bufferqueueGetEntryCount(&state(f.main)->pending_up) == 1,
               "inclusive backlog was rejected or empty input retained");
    sendInput("X");
    twfRequire(! lineIsAlive(f.main) && f.main_finish == 1 && f.sent_count == 0, "overflow failed to settle group");
    teardown();
}

enum
{
    kDrainNormally,
    kCloseBeforeResume,
    kCloseOnWrite,
    kDeadline,
    kWorkerStop,
    kRefuseTimer,
    kEmpty,
};

static void testSourceFinishDrainsWinner(void)
{
    twfSetCase("Fisher source Finish moves AB to its paused winner until drain, loss, deadline or Stop");
    for (unsigned mode = kDrainNormally; mode <= kEmpty; ++mode)
    {
        setup();
        start();
        line_t *winner = f.child[kWinner];
        if (mode != kEmpty)
            sendInput("A");
        tunnelPrevDownstreamPause(f.next, winner);
        tunnelNextUpstreamPause(f.owner, f.main);
        reply(winner, "FISH!");
        if (mode != kEmpty)
            sendInput("B");
        if (mode == kRefuseTimer)
            f.deadline_refusal = kCloseDrainTimeoutMs;
        tunnelCloseFrom(f.owner, f.main, NULL);
        twfRequire(! lineIsAlive(f.main) && inventory()->mains == NULL, "drain retained its finished source");
        if (mode < kRefuseTimer)
        {
            close_drain_t *drain = &state(winner)->close_drain;
            twfRequire(lineIsAlive(winner) && state(winner)->main_line == NULL && f.env.loop->ntimers == 1 &&
                           f.sent_count == 0 && f.peer_resume == 1 && inventory()->drains == drain,
                       "main Finish dropped, blocked or forwarded a paused winner backlog");
            const uint64_t deadline = drain->deadline_ms;
            tunnelPrevDownstreamPause(f.next, winner);
            twfRequire(drain->deadline_ms == deadline, "duplicate Pause restarted the drain deadline");
            if (mode == kCloseBeforeResume)
                tunnelCloseFrom(f.next, winner, NULL);
            else if (mode == kWorkerStop)
                stopWorker();
            else
            {
                f.close_on_write    = mode == kCloseOnWrite;
                f.pressure_on_write = mode == kDeadline;
                tunnelPrevDownstreamResume(f.next, winner);
                turn();
            }
            if (mode == kDeadline)
            {
                twfRequire(stringCompare(f.sent, "A") == 0 && drain->deadline_ms == deadline,
                           "drain crossed Pause or restarted the deadline");
                drain->deadline_ms = getHRTimeUs() / 1000U;
                twfRequire(wtimerReset(drain->timer, 1), "could not advance drain deadline");
                for (unsigned i = 0; i < 4 && lineIsAlive(winner); ++i)
                    discard wloopProcessEvents(f.env.loop, 10);
            }
        }
        const bool  remote_loss = mode == kCloseBeforeResume || mode == kCloseOnWrite;
        const char *expected = mode == kDrainNormally ? "AB" : (mode == kCloseOnWrite || mode == kDeadline) ? "A" : "";
        twfRequire(! lineIsAlive(winner) && f.child_finish[kWinner] == ! remote_loss && f.main_finish == 0 &&
                       stringCompare(f.sent, expected) == 0,
                   "drain retained the winner, reordered bytes or reflected Finish");
        teardown();
    }
}

static void testStopBeforeReplay(void)
{
    twfSetCase("Fisher Stop cancels a queued winner replay");
    setup();
    start();
    sendInput("A");
    reply(f.child[kWinner], "FISH!");
    twfRequire(wloopDeferPending(&state(f.child[kWinner])->wake), "independent backlog was not scheduled");
    stopWorker();
    twfRequire(f.sent_count == 0 && f.main_finish == 1 && f.child_finish[kWinner] == 1,
               "worker stop restarted pending output or lost a terminal notice");
    teardown();
}

int main(void)
{
    testReciprocalClose();
    testStartup();
    testSelectionBeforeEst();
    testBlockedProbes();
    testFailureAndStop();
    testBackloggedInit();
    testOwnerLossAgainstReply();
    testPressureAndOrdering();
    testPressureReentry();
    testBlockedWinner();
    testDetachedParkedWinner();
    testFinalWriteFeedback();
    testPendingBudget();
    testSourceFinishDrainsWinner();
    testStopBeforeReplay();
    puts("ConnectionFisherClient race tests passed");
    return 0;
}
