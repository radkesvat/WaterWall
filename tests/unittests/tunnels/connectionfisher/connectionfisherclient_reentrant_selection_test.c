/*
 * waterwall.connectionfisherclient_reentrant_selection_unit
 *
 * Drive real races with one to three candidates. Observe creator references, queued
 * startup, reciprocal loss, protocol and transport pressure, late replies
 * and independent settlement after the application has closed.
 */
#include "ConnectionFisherClient/interface.h"
#include "ConnectionFisherClient/structure.h"
#include "fixtures/failure/tunnel_line_failure_harness.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "wloop_internal.h"

#if defined(FISHER_PROXY_CHAIN) && WW_HAVE_SPLICE
#include "HttpProxyClient/interface.h"
#include <unistd.h>
#endif

enum
{
    kCandidates = 3,
    kWinner     = 0,
    kLoser      = 1,
    kSibling    = 2,
};

typedef struct race_s
{
    twf_payload_gate_t gate;
    twf_worker_env_t env;
    node_t           descriptor, proxy_descriptor;
    tunnel_t        *proxy;
    unsigned         connects, commits, settled, canceled;
    tunnel_t        *owner, *client, *next;
    tunnel_chain_t  *chain;
    line_t          *main, *child[kCandidates];
    unsigned         inits, probes, child_finish[kCandidates], main_finish, est;
    unsigned           filler, pressure_burst;
    unsigned         deadline_refusal, candidates, writer;
    unsigned         probed[kCandidates], child_cleanup[kCandidates], main_cleanup;
    unsigned         aborts[kCandidates], main_aborted;
    uint64_t         clock_ms, validation_ms;
    size_t           expected_body;
    bool             malformed, bare, yielded;
    bool             est_on_init, block_probes, answer, send_on_est, close_on_est, refuse_every_init;
    bool             sibling_close, sibling_entered, close_winner;
    bool             pressure_on_write, echo_response, close_on_write, inject_input;
    char             sent[32], received[32];
    size_t           sent_count, received_count;
} race_t;

static race_t f;

unsigned long long __real_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void);
unsigned long long __wrap_getHRTimeUs(void)
{
    return f.clock_ms == 0 ? __real_getHRTimeUs() : f.clock_ms * 1000U;
}

wtimer_t *__real_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms);
wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms);
wtimer_t *__wrap_wtimerAddDeadline(wloop_t *loop, wtimer_cb callback, uint32_t delay_ms)
{
    /* Detached drains arm the remaining interval, which can be shorter
     * than the full timeout by the time the loop is sampled. */
    if ((f.deadline_refusal == kCloseDrainTimeoutMs && delay_ms > kConnectionFisherTimeoutMs) ||
        f.deadline_refusal == delay_ms)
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
    connectionfisherclient_lstate_t *ls = state(line);
    const unsigned                   i  = ls->child_slot;
    twfRequire(i < f.candidates && f.child[i] == NULL && line != f.main, "unexpected candidate Init");
    f.child[i] = line;
    ++f.inits;
    lineRef(line);
    twfRequire(ls->role == kConnectionFisherClientRoleChild &&
                   addresscontextGetTransportOffer(lineGetDestinationAddressContext(line)) ==
                       kAddressContextTransportTcp,
               "candidate Init lost prepared context");
    connectionfisherclient_lstate_t *main_ls = state(f.main);
    twfRequire(ls->main_line == f.main && main_ls->open_child_count == f.candidates,
               "first Init saw a partially published group");
    for (unsigned j = 0; j < f.candidates; ++j)
    {
        line_t *child = main_ls->child_lines[j];
        twfRequire(child != NULL && state(child)->main_line == f.main && state(child)->child_slot == j,
                   "candidate backlink missing during Init");
    }
    if (f.block_probes)
        tunnelHoldUpstreamInput(t, line);
    if (f.refuse_every_init)
        tunnelCloseFrom(t, line);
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

static void observedCleanup(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    if (t == f.owner)
    {
        twfRequire(++f.main_cleanup == 1 && line == f.main, "duplicate main cleanup");
        f.main_aborted += reason == kLineCleanupAbort;
        return;
    }
    const unsigned i = candidateIndex(line);
    twfRequire(++f.child_cleanup[i] == 1, "duplicate child cleanup");
    f.aborts[i] += reason == kLineCleanupAbort;
}

static void nextFinish(tunnel_t *t, line_t *line)
{
    const unsigned i = candidateIndex(line);
    twfRequire(++f.child_finish[i] == 1 && ! lineTunnelIsAttached(line, f.client), "duplicate Finish or live sender");
    if (i != kLoser || ! f.sibling_close)
        return;

    f.sibling_entered = true;
    line_t *target    = f.child[f.close_winner ? kWinner : kSibling];
    if (! f.close_winner)
    {
        twfRequire(state(target)->main_line == NULL, "losing candidate remained selectable");
        reply(target, "FISH!Z");
    }
    tunnelCloseFrom(t, target);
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

static input_result_t nextPayload(tunnel_t *t, line_t *line, input_t *incoming)
{
    sbuf_t        *buf = inputTake(incoming);
    const unsigned i = candidateIndex(line);
    if (! f.probed[i])
    {
        twfRequire(f.inits != 0 && sbufGetLength(buf) == 5 && memoryCompare(sbufGetRawPtr(buf), "FISH?", 5) == 0,
                   "probe lost its Init or waited for Est");
        ++f.probed[i];
        ++f.probes;
        lineReuseBuffer(line, buf);
        if (f.answer)
            reply(line, candidateIndex(line) == kWinner ? "FISH!X" : "FISH!Z");
        return kInputReady;
    }
    twfRequire(i == f.writer && f.child_finish[i] == 0, "application input reached a loser or retired carrier");
    if (f.proxy && ! f.connects)
    {
        twfRequire(sbufGetLength(buf) >= 8 && memoryCompare(sbufGetRawPtr(buf), "CONNECT ", 8) == 0,
                   "first application message was not CONNECT");
        ++f.connects;
        lineReuseBuffer(line, buf);
        return kInputReady;
    }
    if (f.proxy)
    {
        uint8_t raw[kCpuLineCacheSize];
        twfRequire(sbufGetLength(buf) <= sizeof(raw), "bad test body");
        const size_t length = sbufGetLength(buf);
        sbufReadRangeToMemory(buf, raw, length);
        for (size_t j = 0; j < length; ++j)
            twfRequire(raw[j] == (f.sent_count++ ? 'B' : 'A'), "CONNECT upload reordered");
    }
    else if (f.expected_body != 0)
    {
        twfRequire(sbufGetLength(buf) <= f.expected_body - f.sent_count, "repeated upload bytes");
        for (size_t j = 0; j < sbufGetLength(buf); ++j)
            twfRequire(sbufGetRawPtr(buf)[j] == (uint8_t) (f.sent_count++ % 251U), "wrong upload sequence");
    }
    else
        append(buf, f.sent, &f.sent_count);
    lineReuseBuffer(line, buf);
    if (f.close_on_write)
    {
        tunnelCloseFrom(t, line);
        return kInputReady;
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
        for (unsigned j = 0; j < f.pressure_burst; ++j)
            tunnelPrevDownstreamEst(t, line);
        tunnelHoldPressure(t, line, true);
    }
    return kInputReady;
}

static bool sourceHeld(void)
{
    return tunnelConsumerPaused(f.owner, f.main, true);
}

static bool repliesHeld(void)
{
    return tunnelConsumerPaused(f.next, f.child[f.writer], false);
}

static void ownerEst(tunnel_t *t, line_t *line)
{
    twfRequire(line == f.main && ++f.est == 1, "duplicate or wrong main Est");
    if (f.close_on_est)
        tunnelCloseFrom(t, line);
    else if (f.send_on_est)
        sendInput("A");
}

static input_result_t ownerPayload(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    discard t;
    twfRequire(line == f.main && ! f.main_finish, "reply reached wrong line or retired owner");
    append(buf, f.received, &f.received_count);
    lineReuseBuffer(line, buf);
    return kInputReady;
}

static void ownerFinish(tunnel_t *t, line_t *line)
{
    discard t;
    twfRequire(line == f.main && ++f.main_finish == 1, "wrong or duplicate main Finish");
}

static void setupChain(unsigned count, bool proxy)
{
    memoryZero(&f, sizeof(f));
    f.candidates = count;
    twfWorkerEnvSetup(&f.env, 8192, proxy ? 32 : 0);
    f.descriptor                    = nodeConnectionFisherClientGet();
    f.descriptor.node_settings_json = cJSON_Parse("{\"simultaneous-tries-perline\":3}");
    f.client                        = connectionfisherclientTunnelCreate(&f.descriptor);
    f.owner                         = tunnelCreate(NULL, 0, 0);
    f.next                          = tunnelCreate(NULL, 0, 0);
    twfRequire(f.client && f.owner && f.next, "could not construct race");
    ((connectionfisherclient_tstate_t *) tunnelGetState(f.client))->simultaneous_tries_perline = count;
    f.owner->onLineCleanup = f.next->onLineCleanup = observedCleanup;
    f.owner->fnEstD                                = ownerEst;
    f.owner->fnPayloadD                            = ownerPayload;
    f.owner->fnFinishD                             = ownerFinish;
    f.next->fnInitU                                = nextInit;
    f.next->fnPayloadU                             = nextPayload;
    f.next->fnFinishU                              = nextFinish;
    tunnelBind(f.client, f.next);
#if defined(FISHER_PROXY_CHAIN) && WW_HAVE_SPLICE
    if (proxy)
    {
        f.proxy_descriptor                    = nodeHttpProxyClientGet();
        f.proxy_descriptor.next               = (char *) "fisher";
        f.proxy_descriptor.hash_next          = 1;
        f.proxy_descriptor.node_settings_json = cJSON_Parse("{\"target-address\":\"origin.example\",\"port\":443}");
        f.proxy                               = httpproxyclientTunnelCreate(&f.proxy_descriptor);
        twfRequire(f.proxy != NULL, "could not construct CONNECT client");
        tunnelBind(f.owner, f.proxy);
        tunnelBind(f.proxy, f.client);
        tunnel_t *path[] = {f.owner, f.proxy, f.client, f.next};
        f.chain          = twfChainCreate(path, ARRAY_SIZE(path), false);
    }
    else
#endif
    {
        tunnelBind(f.owner, f.client);
        tunnel_t *path[] = {f.owner, f.client, f.next};
        f.chain          = twfChainCreate(path, ARRAY_SIZE(path), false);
    }
    f.main = twfObservedLine(f.owner);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(f.main), kAddressContextTransportBoth);
}

static void setupCandidates(unsigned count)
{
    setupChain(count, false);
}

static void setup(void)
{
    setupCandidates(kCandidates);
}

static void start(void)
{
    tunnelNextUpstreamInit(f.owner, f.main);
    if (f.deadline_refusal == kConnectionFisherTimeoutMs)
        twfRequire(f.inits == 0 && f.probes == 0, "failed timer admitted candidate operations");
    else
        twfRequire(f.inits == f.candidates && f.probes == (f.refuse_every_init ? 0U : f.candidates),
                   "candidate Init, probe or refusal was lost");
}

static void turn(void)
{
    discard wloopProcessEvents(f.env.loop, 0);
}

static void stopWorker(void)
{
    const ww_lifecycle_context_t *context = wwLifecycleProcessShutdown();
    discard                       wloopRequestQuiesce(f.env.loop);
    wloopBeginQuiesce(f.env.loop);
    tunnelDispatchQuiesce(&f.env.worker);
    f.client->onWorkerQuiesce(f.client, 0, context);
    wloopQuiesceNormalWork(f.env.loop);
    tunnelDispatchDrain(&f.env.worker);
    f.client->onWorkerStop(f.client, 0, context);
}

static void teardown(void)
{
    if (lineIsAlive(f.main))
        tunnelCloseFrom(f.owner, f.main);
    twfRequire(inventory()->mains == NULL && inventory()->drains == NULL && f.main_cleanup == 1,
               "worker retained a race or drain, or missed cleanup");
    twfReleaseObservedLine(f.main);
    for (unsigned i = 0; i < kCandidates; ++i)
        if (f.child[i] != NULL)
        {
            twfRequire(f.child_cleanup[i] == 1, "missing child cleanup");
            twfReleaseObservedLine(f.child[i]);
        }
    twfChainDestroy(f.chain);
    if (f.proxy != NULL)
    {
        f.proxy->onDestroy(f.proxy, wwLifecycleProcessShutdown());
        cJSON_Delete(f.proxy_descriptor.node_settings_json);
        memoryFree(f.proxy_descriptor.type);
    }
    tunnelDestroy(f.next);
    tunnelDestroy(f.client);
    tunnelDestroy(f.owner);
    cJSON_Delete(f.descriptor.node_settings_json);
    memoryFree(f.descriptor.type);
    twfWorkerEnvTeardown(&f.env);
}

static void testReciprocalClose(void)
{
    twfSetCase("Fisher sibling loss and late response during selection and main close");
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        setup();
        start();
        f.sibling_close = true;
        f.close_winner  = mode == 2;
        if (mode == 1)
            tunnelCloseFrom(f.owner, f.main);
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
        twfRequire(f.est == 1 && ! tunnelWakePending(&state(f.main)->wake) && f.main_finish == 0,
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

static input_result_t queueWinnerThenLoserEst(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    discard t;
    discard line;
    // Both events wait for this frame. Selection detaches the loser before its Est arrives.
    reply(f.child[kWinner], "FISH!X");
    tunnelPrevDownstreamEst(f.next, f.child[kLoser]);
    return kInputReady;
}

static void testSelectionBeforeEst(void)
{
    twfSetCase("Fisher forwards data before Est and ignores a detached candidate's queued Est");
    setup();
    start();
    sendInput("A");
    f.owner->fnPayloadU = queueWinnerThenLoserEst;
    tunnelUpstreamPayload(f.owner, f.main, bytes("start"));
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
        tunnelReleaseUpstreamInput(f.next, f.child[i]);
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
            twfRequire(tunnelTimerReset(&state(f.main)->wake, 1), "could not advance selection timeout");
            for (unsigned i = 0; i < 4 && lineIsAlive(f.main); ++i)
                discard wloopProcessEvents(f.env.loop, 10);
        }
        else if (mode == 3)
            stopWorker();
        twfRequire(! lineIsAlive(f.main) && f.main_finish == (mode == 0) && f.main_aborted == (mode != 0),
                   "failed race retained its main or fabricated a successful completion");
        for (unsigned i = 0; i < kCandidates; ++i)
            if (f.child[i] != NULL)
                twfRequire(! lineIsAlive(f.child[i]) && ! f.child_finish[i] && f.aborts[i] == (mode != 0),
                           "candidate loss reflected or missed cleanup");
        teardown();
    }

    setup();
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(f.main), IP_PROTO_UDP);
    tunnelNextUpstreamInit(f.owner, f.main);
    twfRequire(f.inits == 0 && f.main_finish == 1 && ! lineIsAlive(f.main), "UDP offer started a TCP race");
    teardown();
}

static size_t startupFeedback(void)
{
    // Multiple dispatcher turns with room for the first candidate's Est.
    return kLineControlReserve / tunnelQueuedEventSize() - 1;
}

static input_result_t startBehindFeedback(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    const size_t count = startupFeedback();
    for (size_t i = 0; i < count; ++i)
        tunnelDownstreamEst(t, line);
    tunnelNextUpstreamInit(t, line);
    for (unsigned i = 0; i < kCandidates; ++i)
    {
        line_t *child = state(line)->child_lines[i];
        twfRequire(lineCanStartWork(child, f.client) && ! lineTunnelIsAttached(child, f.next) &&
                       tunnelDispatchHasRunnableEntries(child) && tunnelPayloadPending(child, true),
                   "backlogged candidate lost its queued Init or probe");
    }
    return kInputReady;
}

static void consumeFiller(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    if (f.filler == startupFeedback())
        ownerEst(t, line);
    else
        ++f.filler;
}

static void testBackloggedInit(void)
{
    twfSetCase("Fisher preserves candidate Init, probe and Est behind earlier feedback");
    setup();
    f.est_on_init      = true;
    f.owner->fnPayloadU = startBehindFeedback;
    f.owner->fnEstD     = consumeFiller;
    tunnelUpstreamPayload(f.owner, f.main, bytes("start"));
    twfRequire(f.filler > 0 && f.filler < kTunnelDispatchQuantum && f.inits == f.candidates &&
                   f.probes == f.candidates && f.est == 0,
               "rotation starved the candidates or Est overtook its own line's earlier input");
    const size_t count = startupFeedback();
    for (size_t i = 0; i <= (count + 3 * kCandidates + 1) / kTunnelDispatchQuantum; ++i)
        turn();
    twfRequire(f.inits == kCandidates && f.probes == kCandidates && ! f.main_finish && f.filler == count &&
                   f.est == 1 && ! state(f.main)->selected_child,
               "backlogged race lost feedback, candidate Init, probe or early Est");
    teardown();
}

static void queueWinnerAndClose(tunnel_t *t, line_t *line)
{
    reply(f.child[kWinner], "FISH!X");
    tunnelCloseFrom(t, line);
}

static input_result_t closeDuringInput(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    lineReuseBuffer(line, buf);
    queueWinnerAndClose(t, line);
    return kInputReady;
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
            f.owner->fnPayloadU = closeDuringInput;
            tunnelUpstreamPayload(f.owner, f.main, bytes("close"));
        }
        else
        {
            f.owner->fnEstD = queueWinnerAndClose;
            tunnelDownstreamEst(f.owner, f.main);
        }
        twfRequire(! lineIsAlive(f.main) && f.main_finish == 0 && f.received_count == 0 &&
                       f.child_finish[kWinner] == 1 && f.child_finish[kLoser] == 1 && f.child_finish[kSibling] == 1,
                   "queued close resurrected a winner or delivered to a retired owner");
        teardown();
    }
}

static void testPressureAndOrdering(void)
{
    twfSetCase("Fisher early Est, coalesced body, nested hold and application backlog order");
    setup();
    start();
    f.send_on_est = true;
    tunnelPrevDownstreamEst(f.next, f.child[kLoser]);
    twfRequire(f.est == 1, "an associated candidate's Est waited for selection");
    tunnelPrevDownstreamEst(f.next, f.child[kWinner]);
    twfRequire(f.est == 1 && f.sent_count == 0 && ! state(f.main)->selected_child,
               "transport Est waited for selection or let application data through");
    tunnelHoldPressure(f.next, f.child[kWinner], true);
    tunnelHoldPressure(f.owner, f.main, false);
    twfRequire(! repliesHeld(), "source reply pressure stalled probe exchange");
    reply(f.child[kWinner], "FISH!X");
    sendInput("B");
    turn();
    twfRequire(f.sent_count == 0 && sourceHeld() && repliesHeld(), "selection ignored one side of pressure");
    tunnelReleaseInput(f.owner, f.main, false);
    twfRequire(! repliesHeld(), "reply release missed the selected carrier");
    f.pressure_on_write = f.inject_input = f.echo_response = true;
    tunnelReleaseInput(f.next, f.child[kWinner], true);
    turn();
    twfRequire(stringCompare(f.sent, "A") == 0 && stringCompare(f.received, "XY") == 0 && sourceHeld(),
               "independent replay passed a hold or displaced the coalesced body");
    tunnelReleaseInput(f.next, f.child[kWinner], true);
    turn();
    for (unsigned i = 0; i < 4 && sourceHeld(); ++i)
        turn();
    twfRequire(stringCompare(f.sent, "ABC") == 0 && ! sourceHeld(),
               "nested application bytes overtook backlog or released pressure twice");
    teardown();
}

static void testPressureReentry(void)
{
    twfSetCase("Fisher preserves new input and owner close across a producer hold and release");
    for (unsigned close = 0; close < 3; ++close)
    {
        setup();
        start();
        f.send_on_est = true;
        tunnelPrevDownstreamEst(f.next, f.child[kWinner]);
        twfRequire(! f.sent_count && sourceHeld() && tunnelInputHasItem(f.client, f.main, true),
                   "the retained upload did not hold the application");
        if (close == 1)
        {
            tunnelCloseFrom(f.owner, f.main);
            twfRequire(tunnelFinishIsDeferred(f.client, f.main) && ! f.sent_count,
                       "preselection source close discarded its charged input");
            reply(f.child[kWinner], "FISH!");
            turn();
            twfRequire(f.sent_count == 1 && f.sent[0] == 'A', "deferred source close lost pending input");
        }
        else
        {
            sendInput("B");
            reply(f.child[kWinner], "FISH!");
            for (unsigned i = 0; i < 4 && sourceHeld(); ++i)
                turn();
            twfRequire(stringCompare(f.sent, "AB") == 0 && ! sourceHeld(), "release displaced older writes");
            if (close == 2)
                tunnelCloseFrom(f.owner, f.main);
            else
            {
                sendInput("C");
                tunnelHoldPressure(f.next, f.child[kWinner], true);
                twfRequire(stringCompare(f.sent, "ABC") == 0 && sourceHeld(), "new transport hold lost the FIFO");
                tunnelReleaseUpstreamInput(f.next, f.child[kWinner]);
                turn();
                twfRequire(! sourceHeld(), "remaining transport hold never released");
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
    twfSetCase("Fisher keeps the delivered upload while the winning transport holds input");
    for (unsigned count = 1; count <= 2; ++count)
    {
        setup();
        start();
        sendInput("A");
        if (count == 2)
            sendInput("B");
        line_t *winner = f.child[kWinner];
        reply(winner, "FISH!");
        tunnelHoldUpstreamInput(f.next, winner);
        turn();
        turn();
        twfRequire(! tunnelPayloadPending(winner, true) && ! tunnelDispatchHasRunnableEntries(winner) &&
                       tunnelNotifyPending(f.client, winner, true, kNotifyWritable) &&
                       ! tunnelWakePending(&state(winner)->wake) && sourceHeld() && f.sent_count == 0 &&
                       tunnelInputHasItem(f.client, f.main, true) &&
                       tunnelReceiverPayloadPending(f.client, f.main, true) == (count == 2),
                   "blocked handoff resumed the source, popped a suffix or polled");
        tunnelReleaseUpstreamInput(f.next, winner);
        for (unsigned i = 0; i < 4 && sourceHeld(); ++i)
            turn();
        twfRequire(! sourceHeld() && stringCompare(f.sent, count == 1 ? "A" : "AB") == 0,
                   "winner failed to restart when the parked delivery settled");
        teardown();
    }
}

static void testDetachedParkedWinner(bool close_first)
{
    twfSetCase("Fisher retains its parked final upload across an orderly source Finish");
    setup();
    start();
    line_t *winner = f.child[kWinner];
    reply(winner, "FISH!");
    // The main callback queues A on the winner. Close the source or
    // block the transport first, before the worker can deliver A.
    wloopEnterOperation();
    sendInput("A");
    if (close_first)
        tunnelCloseFrom(f.owner, f.main);
    twfParkPayload(&f.gate, f.next, winner, true);
    wloopLeaveOperation(f.env.loop);
    if (! close_first)
        tunnelCloseFrom(f.owner, f.main);
    turn();
    twfRequire(! lineIsAlive(f.main) && lineIsAlive(winner) && inventory()->drains && ! f.sent_count &&
                   tunnelPayloadPending(winner, true),
               "detachment dropped the parked handoff or retained the source");
    twfReleasePayload(&f.gate);
    turn();
    twfRequire(! lineIsAlive(winner) && f.child_finish[kWinner] == 1 && stringCompare(f.sent, "A") == 0,
               "detached winner did not close once after delivery of its final handoff");
    teardown();
}

static void testFinalWriteFeedback(void)
{
    twfSetCase("Fisher holds the source until feedback from the final write settles");
    for (unsigned i = kTunnelDispatchQuantum - 1; i <= kTunnelDispatchQuantum + 1; ++i)
    {
        setup();
        start();
        sendInput("A");
        f.pressure_burst    = i;
        f.pressure_on_write = true;
        reply(f.child[kWinner], "FISH!");
        turn();
        twfRequire(sourceHeld() && f.sent_count == 1,
                   "final write released source while transport feedback was pending");
        turn();
        twfRequire(sourceHeld() && tunnelConsumerPaused(f.client, f.child[kWinner], true),
                   "transport hold did not preserve the source hold");
        tunnelReleaseInput(f.next, f.child[kWinner], true);
        turn();
        twfRequire(! sourceHeld() && f.sent_count == 1, "final release waited for new input");
        teardown();
    }
}

static void testPendingBudget(void)
{
    twfSetCase("Fisher early input shares the WW budget with the following queued delivery");
    setup();
    start();
    const size_t count = 2 * kTunnelPayloadHandoffBytes + 1U;
    sbuf_t      *buf   = bufferpoolGetBestFit(f.env.pool, count, 0);
    sbufSetLength(buf, count);
    memoryZero(sbufGetMutablePtr(buf), count);
    tunnelNextUpstreamPayload(f.owner, f.main, buf);
    sendInput("");
    twfRequire(lineIsAlive(f.main) && tunnelInputBytes(f.client, f.main, true) == count &&
                   lineQueuedPayloadCount(f.main, true) == 1 && lineInputCost(f.main, true).charge > count,
               "an empty delivery was lost or entered the blocked receiver");
    sendInput("X");
    twfRequire(lineQueuedPayloadCount(f.main, true) == 2 && tunnelInputBytes(f.client, f.main, true) == count,
               "in-flight input entered a blocked receiver");
    tunnelFailLine(f.owner, f.main);
    teardown();

    setup();
    start();
    twfRequire(lineTryRebindBudget(f.owner, f.main, true, NULL, 0), "failed to install the test ceiling");
    sendInput("Q");
    twfRequire(! lineIsAlive(f.main) && ! f.main_finish && f.main_aborted && f.sent_count == 0,
               "required retention exceeding the data budget completed gracefully");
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

static void preload(size_t length)
{
    f.expected_body = length;
    sbuf_t *buf     = bufferpoolGetBestFit(f.env.pool, length, 0);
    sbufSetLength(buf, length);
    for (size_t i = 0; i < length; ++i)
        sbufGetMutablePtr(buf)[i] = (uint8_t) (i % 251U);
    tunnelNextUpstreamPayload(f.owner, f.main, buf);
}

static input_result_t pauseFirstUpload(tunnel_t *t, line_t *line, input_t *input)
{
    discard nextPayload(t, line, input);
    if (f.sent_count == 1)
        tunnelHoldUpstreamInput(t, line);
    return kInputReady;
}

static void testWinnerReadEOF(bool application_first)
{
    twfSetCase("Fisher retains admitted uploads through a winner's read EOF");
    setupCandidates(1);
    start();
    line_t *winner = f.child[0];
    reply(winner, "FISH!");
    f.next->fnPayloadU = pauseFirstUpload;
    f.next->fnFinishU  = tunnelDeferFinish;
    /* A and B have reached the winner's line before the first write
     * can feed pressure back to the application. */
    wloopEnterOperation();
    sendInput("X");
    sendInput("A");
    sendInput("B");
    wloopLeaveOperation(f.env.loop);
    twfRequire(sourceHeld() && stringCompare(f.sent, "X") == 0 && lineQueuedPayloadCount(winner, true) == 2,
               "expected both uploads behind the transport gate");
    if (application_first)
        tunnelCloseFrom(f.owner, f.main);
    tunnelCloseAfterInput(f.next, winner, true);
    if (! application_first)
        tunnelCloseFrom(f.owner, f.main);
    turn();
    twfRequire(! lineIsAlive(f.main) && lineIsAlive(winner) && inventory()->drains &&
                   lineQueuedPayloadCount(winner, true) == 2 && ! f.aborts[0],
               "wire EOF canceled writes already accepted by the winner");
    tunnelReleaseUpstreamInput(f.next, winner);
    turn();
    twfRequire(tunnelFinishIsDeferred(f.next, winner) && stringCompare(f.sent, "XAB") == 0,
               "wire EOF overtook an accepted upload");
    tunnelCompleteFinish(f.next, winner);
    twfRequire(! lineIsAlive(winner) && ! f.aborts[0] && ! f.main_finish,
               "deferred EOF failed to settle the winner independently");
    teardown();
}

static void testSealedWinnerWithPrivateSuffix(void)
{
    twfSetCase("Fisher fails a private suffix that still needs a sealed edge");
    setupCandidates(1);
    start();
    line_t *winner = f.child[0];
    reply(winner, "FISH!");
    wloopEnterOperation();
    sendInput("A");
    twfParkPayload(&f.gate, f.next, winner, true);
    sendInput("B");
    wloopLeaveOperation(f.env.loop);
    turn();
    twfRequire(tunnelPayloadPending(winner, true) && tunnelInputBytes(f.client, f.main, true) == 1,
               "expected one private byte behind a parked handoff");
    tunnelCloseAfterInput(f.next, winner, true);
    tunnelCloseFrom(f.owner, f.main);
    twfRequire(f.main->aborting && f.aborts[0] == 1 && ! f.child_finish[0] && ! f.sent_count,
               "private suffix loss completed as an orderly upload");
    teardown();
}

static void testSourceFinishDrainsWinner(void)
{
    twfSetCase("Fisher source Finish moves AB to its paused winner until drain, loss, deadline or Stop");
    for (unsigned mode = kDrainNormally; mode <= kEmpty; ++mode)
    {
        setup();
        start();
        line_t *winner = f.child[kWinner];
        if (mode == kDeadline || mode == kCloseOnWrite)
            preload(kTunnelPayloadHandoffBytes + 1U);
        else if (mode != kEmpty)
            sendInput("AB");
        tunnelHoldPressure(f.next, winner, true);
        tunnelHoldPressure(f.owner, f.main, false);
        reply(winner, "FISH!");
        if (mode == kRefuseTimer)
            f.deadline_refusal = kCloseDrainTimeoutMs;
        tunnelCloseFrom(f.owner, f.main);
        twfRequire(! lineIsAlive(f.main) && inventory()->mains == NULL, "drain retained its finished source");
        if (mode < kRefuseTimer)
        {
            close_drain_t *drain = &state(winner)->close_drain;
            twfRequire(lineIsAlive(winner) && state(winner)->main_line == NULL && drain->timer != NULL &&
                           f.sent_count == 0 && ! repliesHeld() && inventory()->drains == drain,
                       "main Finish dropped, blocked or forwarded a paused winner backlog");
            const uint64_t deadline = drain->deadline_ms;
            tunnelHoldPressure(f.next, winner, true);
            twfRequire(drain->deadline_ms == deadline, "duplicate hold restarted the drain deadline");
            if (mode == kCloseBeforeResume)
                tunnelCloseFrom(f.next, winner);
            else if (mode == kWorkerStop)
                stopWorker();
            else
            {
                f.close_on_write    = mode == kCloseOnWrite;
                f.pressure_on_write = mode == kDeadline;
                tunnelReleaseInput(f.next, winner, true);
                turn();
            }
            if (mode == kDeadline)
            {
                twfRequire(f.sent_count == kTunnelPayloadHandoffBytes && drain->deadline_ms == deadline,
                           "drain crossed hold or restarted the deadline");
                drain->deadline_ms = getHRTimeUs() / 1000U;
                twfRequire(wtimerReset(drain->timer, 1), "could not advance drain deadline");
                for (unsigned i = 0; i < 4 && lineIsAlive(winner); ++i)
                    discard wloopProcessEvents(f.env.loop, 10);
            }
        }
        const bool   complete = mode == kDrainNormally || mode == kEmpty;
        const size_t expected = mode == kDrainNormally                         ? 2
                                : (mode == kCloseOnWrite || mode == kDeadline) ? kTunnelPayloadHandoffBytes
                                                                               : 0;
        twfRequire(! lineIsAlive(winner) && f.child_finish[kWinner] == complete && f.main_finish == 0 &&
                       f.sent_count == expected && (mode != kDrainNormally || stringCompare(f.sent, "AB") == 0),
                   "drain retained the winner, reordered bytes or reflected Finish");
        teardown();
    }
}

static void testUploadWakeDeadline(void)
{
    twfSetCase("Fisher checks the linked main deadline at selection and upload wake");
    enum
    {
        kEarlyResume,
        kAtDeadline,
        kDelayedWake,
        kAfterYield,
        kLateSelection,
        kTransferred
    };
    for (unsigned mode = kEarlyResume; mode <= kTransferred; ++mode)
    {
        setupCandidates(1);
        GSTATE.line_close_timeout_ms = 25;
        f.clock_ms                   = 1000;
        start();
        line_t *winner = f.child[kWinner];
        tunnelHoldPressure(f.next, winner, true);

        // Submit the burst before the source sees the hold. B parks ahead
        // of Finish, so the main still owns the first buffer when FISH! arrives.
        wloopEnterOperation();
        if (mode == kAfterYield)
            preload(kTunnelPayloadHandoffBytes + 1U);
        else
            sendInput("A");
        if (mode != kTransferred)
            sendInput("B");
        tunnelCloseFrom(f.owner, f.main);
        wloopLeaveOperation(f.env.loop);
        twfRequire(twfCloseDeadlineMS(f.main) == 1025, "Finish did not start the main deadline");
        f.clock_ms = mode == kLateSelection ? 1025 : 1024;
        reply(winner, "FISH!");
        if (mode == kLateSelection)
        {
            twfRequire(f.main->aborting && ! lineIsAlive(f.main) && ! lineIsAlive(winner) && f.aborts[kWinner] &&
                           ! f.child_finish[kWinner] && ! f.sent_count,
                       "late selection kept an expired main alive until transport release");
            teardown();
            continue;
        }
        if (mode == kTransferred)
            twfRequire(! lineIsAlive(f.main) && ! state(winner)->main_line &&
                           state(winner)->close_drain.deadline_ms == 31000,
                       "winner did not take over the upload at Finish");
        else
            twfRequire(state(winner)->main_line == f.main && tunnelReceiverPayloadPending(f.client, f.main, true) &&
                           ! tunnelDispatchHasRunnableEntries(f.main),
                       "expected B and Finish to wait behind the main's retained upload");

        f.clock_ms = mode == kAtDeadline || mode == kTransferred ? 1025 : 1024;
        tunnelReleaseInput(f.next, winner, true);
        if (mode == kAfterYield)
        {
            turn();
            twfRequire(f.sent_count == kTunnelPayloadHandoffBytes, "large upload did not yield with a suffix");
        }
        if (mode == kDelayedWake || mode == kAfterYield)
        {
            twfRequire(tunnelWakePending(&state(winner)->wake), "expected a pending upload wake before expiry");
            f.clock_ms = 1025;
        }
        for (unsigned i = 0; i < 4 && lineIsAlive(winner); ++i)
            turn();

        const bool complete = mode == kEarlyResume || mode == kTransferred;
        if (complete)
            twfRequire(stringCompare(f.sent, mode == kEarlyResume ? "AB" : "A") == 0, "eligible upload lost bytes");
        else
            twfRequire(f.sent_count == (mode == kAfterYield ? kTunnelPayloadHandoffBytes : 0),
                       "winner sent bytes from the expired main");
        twfRequire(! lineIsAlive(f.main) && ! lineIsAlive(winner) && f.main->aborting == ! complete &&
                       f.aborts[kWinner] == ! complete && f.child_finish[kWinner] == complete && ! f.main_finish,
                   "upload wake settled the wrong close outcome");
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
    twfRequire(tunnelWakePending(&state(f.child[kWinner])->wake), "independent backlog was not scheduled");
    stopWorker();
    twfRequire(f.sent_count == 0 && f.main_aborted && f.aborts[kWinner] && ! f.child_finish[kWinner],
               "worker stop restarted pending output or lost a terminal notice");
    teardown();
}

static void queueRace(tunnel_t *owner, line_t *main)
{
    discard owner;
    line_t *x = f.child[0], *y = f.child[1];
    if (f.yielded)
        for (unsigned i = 0; i < kTunnelDispatchQuantum / 2 - 1; ++i)
        {
            tunnelPrevDownstreamEst(f.next, x);
            tunnelPrevDownstreamEst(f.next, y);
        }
    reply(x, "FI");
    reply(x, f.malformed ? (f.bare ? "SH?" : "SH?x") : (f.bare ? "SH!" : "SH!x"));
    reply(y, f.bare ? "FISH!" : "FISH!y");
    twfRequire(! state(main)->selected_child && ! f.received_count && ! f.sent_count,
               "a candidate entered during the submitting frame");
}

static void testRotatingWinners(void)
{
    twfSetCase("Fisher selects the first valid completed marker processed by the owner");
    for (unsigned mode = 0; mode < 16; ++mode)
    {
        setupCandidates(2);
        start();
        const bool hold_y = mode & 1U;
        f.malformed       = mode & 2U;
        f.bare            = mode & 4U;
        f.yielded         = mode & 8U;
        f.writer          = hold_y && ! f.malformed ? 0 : 1;
        tunnelPrevDownstreamEst(f.next, f.child[0]);
        sendInput("A");
        if (hold_y)
            tunnelHoldDownstreamInput(f.client, f.child[1]);
        f.owner->fnEstD = queueRace;
        tunnelDownstreamEst(f.owner, f.main);
        if (hold_y)
        {
            if (f.malformed)
                twfRequire(! lineIsAlive(f.child[0]) && f.aborts[0] == 1 && ! state(f.main)->selected_child &&
                               state(f.main)->open_child_count == 1 && ! f.received_count && ! f.sent_count,
                           "bad marker displaced the surviving candidate");
            if (lineTunnelIsAttached(f.child[1], f.client))
                tunnelReleaseDownstreamInput(f.client, f.child[1]);
        }
        for (unsigned i = 0; i < 4; ++i)
            turn();
        twfRequire(state(f.main)->selected_child == f.child[f.writer] && ! lineIsAlive(f.child[! f.writer]) &&
                       f.est == 1 && stringCompare(f.sent, "A") == 0 &&
                       stringCompare(f.received,
                                     f.bare          ? ""
                                     : f.writer == 0 ? "x"
                                                     : "y") == 0,
                   "worker turn order, marker validation or delivery changed the winner");
        teardown();
    }
}

static void testLastCandidateLoss(void)
{
    twfSetCase("a failed attempt cannot reset pressure, Est, accepted uploads or the selection clock");
    for (unsigned live = 0; live < 2; ++live)
    {
        setupCandidates(2);
        start();
        f.writer = 1;
        tunnelPrevDownstreamEst(f.next, f.child[0]);
        tunnelHoldPressure(f.owner, f.main, false);
        tunnelHoldPressure(f.next, f.child[1], true);
        sendInput("A");
        const uint64_t deadline = state(f.main)->selection_deadline_ms;
        reply(f.child[0], "FISH?");
        twfRequire(f.aborts[0] && f.est == 1 && state(f.main)->selection_deadline_ms == deadline &&
                       tunnelInputHeld(f.client, f.main, true) && tunnelConsumerPaused(f.client, f.main, false) &&
                       tunnelInputBytes(f.client, f.main, true) == 1 && sourceHeld() && ! repliesHeld(),
                   "a failed child cleared the live application association");
        tunnelPrevDownstreamEst(f.next, f.child[1]);
        reply(f.child[1], live ? "FISH!y" : "FISH?");
        if (live)
        {
            turn();
            twfRequire(! f.sent_count && repliesHeld() && stringCompare(f.received, "y") == 0,
                       "a surviving winner ignored transport pressure or lost the initial reply");
            tunnelReleaseInput(f.next, f.child[1], true);
            turn();
            twfRequire(stringCompare(f.sent, "A") == 0 && f.est == 1, "an earlier failure stranded the upload");
            tunnelCloseFrom(f.next, f.child[1]);
            twfRequire(f.main_finish == 1 && ! f.main_aborted, "winner loss left the application open");
        }
        else
            twfRequire(f.main_aborted && f.aborts[1] && ! f.main_finish && ! f.sent_count && ! f.received_count,
                       "lost upload produced a successful Finish");
        twfRequire(! lineIsAlive(f.main) && f.inits == 2, "loss restarted candidate selection");
        teardown();
    }
}

static void advanceAfterValidation(tunnel_t *t, line_t *child);

static void advanceBeforeValidation(tunnel_t *t, line_t *child)
{
    discard t;
    twfRequire(child == f.child[0] && tunnelFinishIsDeferred(f.client, f.main) &&
                   ! lineCanStartWork(f.main, f.client) && ! state(f.main)->selected_child,
               "orderly application close canceled the unanswered race");
    f.clock_ms = f.validation_ms;
    t->fnEstD  = advanceAfterValidation;
}

static void advanceAfterValidation(tunnel_t *t, line_t *child)
{
    discard t;
    twfRequire(child == f.child[0] && state(f.main)->selected_child == child && ! f.sent_count &&
                   ! tunnelWakePending(&state(f.main)->wake),
               "selection lost the committed winner before transfer");
    f.clock_ms = 6100;
}

static void queueReplyAndFinish(tunnel_t *owner, line_t *main)
{
    line_t *x = f.child[0];
    reply(x, "FI");
    if (f.yielded)
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamEst(f.next, x);
    tunnelDownstreamEst(f.next, x);
    reply(x, "SH!obsolete");
    tunnelDownstreamEst(f.next, x);
    tunnelCloseFrom(owner, main);
    twfRequire(state(main)->selected_child == NULL && ! f.sent_count && ! f.received_count,
               "candidate interrupted the owner's Est");
}

static void testFinishDuringSelection(void)
{
    twfSetCase("Fisher moves the accepted 100 KiB exactly once across either order of selection and Finish");
    for (unsigned mode = 0; mode < 8; ++mode)
    {
        setupCandidates(1);
        // Keep the fake clock in a nonzero monotonic domain. The race starts at 1 s.
        f.clock_ms      = 1000;
        f.validation_ms = 5900;
        f.yielded       = mode & 2U;
        start();
        preload(100U << 10);
        line_t *x = f.child[0];
        if (mode & 4U)
            tunnelHoldPressure(f.next, x, true);
        else
            tunnelHoldUpstreamInput(f.next, x);
        f.clock_ms = 3000;
        if (mode & 1U)
        {
            reply(x, "FISH!");
            if (f.yielded)
                turn();
            tunnelCloseFrom(f.owner, f.main);
        }
        else
        {
            f.owner->fnEstD = queueReplyAndFinish;
            f.next->fnEstD  = advanceBeforeValidation;
            tunnelDownstreamEst(f.owner, f.main);
        }
        for (unsigned i = 0; i < 4; ++i)
            turn();
        twfRequire(! lineIsAlive(f.main) && lineIsAlive(x) && ! f.sent_count && ! f.received_count && ! f.main_finish &&
                       ! inventory()->mains && inventory()->drains == &state(x)->close_drain &&
                       state(x)->close_drain.deadline_ms == 33000,
                   "winner transfer lost an upload, emitted an obsolete reply or restarted the drain timeout");
        if (mode & 4U)
            tunnelReleaseInput(f.next, x, true);
        else
        {
            twfRequire(! tunnelPayloadPending(x, true) && sbufGetLength(state(x)->detached_upload) == f.expected_body,
                       "blocked upload left the detached winner");
            tunnelReleaseUpstreamInput(f.next, x);
        }
        for (unsigned i = 0; i < 4; ++i)
            turn();
        twfRequire(! lineIsAlive(x) && f.sent_count == f.expected_body && f.child_finish[0] == 1 && ! f.received_count,
                   "independent winner lost, duplicated or reflected final data");
        teardown();
    }

    twfSetCase("expiry, last loss, refused transfer, Abort and Stop cannot complete a pending upload");
    for (unsigned mode = 0; mode < 6; ++mode)
    {
        setupCandidates(1);
        f.clock_ms = 1000;
        start();
        preload(100U << 10);
        wtimer_t *selection = state(f.main)->wake.timer;
        twfRequire(selection != NULL, "selection deadline missing");
        const uint64_t original_expiry = selection->next_timeout;
        f.clock_ms = 3000;
        tunnelCloseFrom(f.owner, f.main);
        twfRequire(tunnelFinishIsDeferred(f.client, f.main) && state(f.main)->selection_deadline_ms == 6000 &&
                       state(f.main)->wake.timer == selection && selection->next_timeout == original_expiry,
                   "preselection close did not retain the exact race");
        if (mode == 0)
        {
            f.clock_ms = 6000;
            reply(f.child[0], "FISH!");
        }
        else if (mode == 1)
            tunnelCloseFrom(f.next, f.child[0]);
        else if (mode == 2)
        {
            f.deadline_refusal = kCloseDrainTimeoutMs;
            reply(f.child[0], "FISH!");
        }
        else if (mode == 3)
            tunnelFailLine(f.client, f.main);
        else if (mode == 4)
            stopWorker();
        else
        {
            f.clock_ms = 6100;
            turn();
        }
        twfRequire(! lineIsAlive(f.main) && ! lineIsAlive(f.child[0]) && ! f.sent_count && ! f.main_finish &&
                       ! f.child_finish[0] && ! inventory()->drains,
                   "failed upload emitted successful completion");
        teardown();
    }
}

#if defined(FISHER_PROXY_CHAIN) && WW_HAVE_SPLICE
static delivery_result_t grantUpload(void *context)
{
    discard context;
    ++f.commits;
    return kDeliveryAccept;
}

static void settleUpload(void *context, bool delivered)
{
    discard context;
    ++f.settled;
    f.canceled += ! delivered;
}

static void testQueuedConnectReply(void)
{
    twfSetCase("a real CONNECT reply from the winner must fit the main line's shared Payload allowance");
    for (unsigned mode = 0; mode < 3; ++mode)
    {
        setupChain(1, true);
        start();
        reply(f.child[0], "FISH!");
        turn();
        twfRequire(f.connects == 1 && sourceHeld() && tunnelInputHeld(f.proxy, f.main, true),
                   "CONNECT setup did not leave the upload gate closed");
        sbuf_t      *ok    = bytes("HTTP/1.1 200 OK\r\n\r\n");
        const size_t room  = mode ? tunnelQueuedEventSize() + sbufGetQueueCharge(ok) - (mode == 2) : 0;
        const size_t total = kLinePayloadLimit - room;
        // A private pipe gives byte precision even with aligned ordinary allocations.
        sbuf_t *b = bufferpoolGetSpliceBuffer(f.env.pool);
        twfRequire(b && sbufGetInitialHeadroom(b) == 32, "missing padded private pipe");
        const size_t payload_space =
            total - 2 * tunnelQueuedEventSize() - 2 * (32 + sizeof(sbuf_t) + kSbufAllocationAlignment);
        const size_t n = 1 + (payload_space - 1) % kCpuLineCacheSize;
        sbuf_t      *a = twfTrackAcquired(sbufCreateWithPadding(payload_space - n, 32));
        sbufAppendBytesInPlace(a, "A", 1);
        uint8_t raw[kCpuLineCacheSize];
        memorySet(raw, 'B', n);
        twfRequire(write(sbufSpliceMetadata(b).pipefd[1], raw, n) == (ssize_t) n, "write private body");
        b->capacity = b->initial_headroom + n;
        sbufSetLength(b, n);
        const tunnel_payload_delivery_t grant = {.commit = grantUpload, .settle = settleUpload};
        twfRequire(tunnelSubmitPayload(f.owner, f.main, true, a, NULL, &grant) == kTunnelPayloadQueued &&
                       tunnelSubmitPayload(f.owner, f.main, true, b, NULL, &grant) == kTunnelPayloadQueued &&
                       lineQueuedCost(f.main, true).charge == total && ! f.commits && ! f.settled,
                   "queued upload charge omitted a record or committed early");
        tunnelPrevDownstreamPayload(f.next, f.child[0], ok);
        turn();
        const bool success = mode == 1;
        twfRequire(lineIsAlive(f.main) == success && f.main_aborted == ! success && ! f.main_finish &&
                       f.sent_count == (success ? 1 + n : 0) && f.settled == 2 && f.commits == (success ? 2 : 0) &&
                       f.canceled == (success ? 0 : 2) && lineQueuedCost(f.main, true).charge == 0 &&
                       lineQueuedCost(f.main, false).charge == 0,
                   "reply crossed capacity, settled twice or lost an exact fit");
        teardown();
    }
}
#endif

int main(void)
{
#if defined(FISHER_PROXY_CHAIN) && WW_HAVE_SPLICE
    testQueuedConnectReply();
#endif
    testFinishDuringSelection();
    testRotatingWinners();
    testLastCandidateLoss();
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
    testDetachedParkedWinner(false);
    testDetachedParkedWinner(true);
    testFinalWriteFeedback();
    testPendingBudget();
    testWinnerReadEOF(false);
    testWinnerReadEOF(true);
    testSealedWinnerWithPrivateSuffix();
    testSourceFinishDrainsWinner();
    testUploadWakeDeadline();
    testStopBeforeReplay();
    puts("ConnectionFisherClient race tests passed");
    return 0;
}
