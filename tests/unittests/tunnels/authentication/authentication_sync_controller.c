/* Real UserController payload and idle-sweep paths for authentication_sync_test.
 * The fixture head owns each normal line; UserController borrows it. */
#include "UserController/structure.h"
#include "authentication_sync_peer.h"
#include "fixtures/managed_lines.h"
#include "fixtures/payload_gate.h"
#include "test_assert.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"
#include "wloop_internal.h"

#define require(c, m) TEST_REQUIRE(TEST_FAILURE_EXIT, c, m)

static uint64_t delivered[2];
static unsigned frames;
static unsigned frame_lengths[1024];
static uint8_t  frame_marks[1024];
static bool     close_in_payload;
static bool     pause_after_yield;
static bool     close_in_resume;
static bool     check_resume_progress;
static unsigned owner_finishes, datagram_borrower_finishes;
static unsigned observed_finishes;

static void recordFinish(tunnel_t *t, line_t *l)
{
    discard t;
    require(lineIsAlive(l), "Finish must hold the allocation through its callback");
    ++observed_finishes;
}

static void datagramBorrowerFinished(tunnel_t *next, line_t *line)
{
    tunnel_t                *controller = next->prev;
    usercontroller_lstate_t *state      = usercontrollerGetLineState(controller, line);
    require(lineIsAlive(line) && state->phase == kUserControllerClosed && ! state->managed,
            "internal close kept the account reservation during Finish");
    ++datagram_borrower_finishes;
}

static void initialized(tunnel_t *t, line_t *l)
{
    discard t;
    discard l;
}

static void finished(tunnel_t *t, line_t *l)
{
    discard t;
    ++owner_finishes;
    discard l;
}

static void consumeBuffer(tunnel_t *t, line_t *l, sbuf_t *b)
{
    tunnel_t *controller = t->prev != NULL ? t->prev : t->next;
    unsigned  direction  = t == controller->next ? 0 : 1;
    delivered[direction] += sbufGetLength(b);
    require(frames < 1024, "controller fixture frame capacity");
    frame_lengths[frames] = sbufGetLength(b);
    frame_marks[frames++] = sbufGetLength(b) != 0 ? sbufGetMutablePtr(b)[0] : 0;
    lineReuseBuffer(l, b);
    if (pause_after_yield)
    {
        pause_after_yield = false;
        for (unsigned i = 0; i < kTunnelDispatchQuantum; ++i)
            tunnelPrevDownstreamEst(t, l);
        tunnelHoldPressure(t, l, true);
    }
    if (close_in_payload)
    {
        close_in_payload = false;
        tunnelCloseFrom(t, l);
    }
}

static input_result_t consumed(tunnel_t *t, line_t *l, input_t *input)
{
    consumeBuffer(t, l, inputTake(input));
    return kInputReady;
}

static input_result_t finishReceiverDuringPayload(tunnel_t *next, line_t *line, input_t *input)
{
    sbuf_t *payload = inputTake(input);
    consumeBuffer(next, line, payload);
    tunnelCloseFrom(next, line);
    return kInputReady;
}

static bool producerPaused(tunnel_t *controller, line_t *line, bool upstream)
{
    return tunnelConsumerPaused(upstream ? controller->prev : controller->next, line, upstream);
}

static void waitForProducer(tunnel_t *controller, line_t *line, bool upstream)
{
    require(tunnelProduce(upstream ? controller->prev : controller->next, line, upstream) == kTunnelFlowWaiting,
            "producer retry did not park behind active pressure");
}

static void resumed(tunnel_t *t, line_t *l)
{
    require(tunnelProduce(t, l, t->prev == NULL) == kTunnelFlowProceed, "early producer retry");
    tunnel_t *controller = t->next != NULL ? t->next : t->prev;
    if (check_resume_progress)
    {
        check_resume_progress           = false;
        usercontroller_lstate_t *ls     = usercontrollerGetLineState(controller, l);
        traffic_shaper_t        *shaper = &ls->directions[t == controller->prev ? 0 : 1].shaper;
        require(trafficshaperPending(shaper) != 0 && tunnelWakePending(&shaper->pacing),
                "a producer retry left retained datagrams without a wake");
    }
    if (close_in_resume)
    {
        close_in_resume = false;
        tunnelCloseFrom(t, l);
    }
}

static tunnel_t *controllerNode(tunnel_t *auth)
{
    tunnel_t *controller = tunnelCreate(NULL, sizeof(usercontroller_tstate_t), kLineStateSize);
    require(controller != NULL, "controller allocation");
    controller->onLineCleanup   = usercontrollerLinestateDestroy;
    controller->fnInitU    = usercontrollerTunnelUpstreamInit;
    controller->fnFinishU  = usercontrollerTunnelUpstreamFinish;
    controller->fnPayloadU = usercontrollerTunnelUpstreamPayload;
    controller->fnEstD     = usercontrollerTunnelDownstreamEst;
    controller->fnFinishD  = usercontrollerTunnelDownstreamFinish;
    controller->fnPayloadD = usercontrollerTunnelDownstreamPayload;
    usercontrollerBindBandwidth(controller);
    usercontroller_tstate_t *ts = tunnelGetState(controller);
    ts->auth_client_tunnel      = auth;
    ts->fixed_payload_mode      = kUserControllerPayloadStream;
    ts->worker_count            = getWorkersCount();
    ts->worker_states           = memoryAllocateZero(sizeof(*ts->worker_states) * ts->worker_count);
    return controller;
}

tunnel_t *authTestControllerCreate(tunnel_t *auth)
{
    tunnel_t *controller = controllerNode(auth);
    tunnel_t *head = tunnelCreate(NULL, 0, 0), *tail = tunnelCreate(NULL, 0, 0);
    require(head != NULL && tail != NULL, "controller fixture allocation");
    head->fnFinishD  = finished;
    head->fnEstD     = initialized;
    head->fnPayloadD = consumed;
    head->onRetryUpstream   = resumed;
    tail->fnInitU    = initialized;
    tail->fnFinishU  = initialized;
    tail->fnPayloadU = consumed;
    tail->onRetryDownstream = resumed;
    tunnelBind(head, controller);
    tunnelBind(controller, tail);
    twfChainCreate((tunnel_t *[]) {head, controller, tail}, 3, false);
    return controller;
}

static line_t *controllerCreateLine(tunnel_t *controller)
{
    usercontroller_tstate_t *ts   = tunnelGetState(controller);
    line_t                  *line = twfObservedLine(controller->prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line),
                                    ts->fixed_payload_mode == kUserControllerPayloadDatagram
                                        ? kAddressContextTransportUdp
                                        : kAddressContextTransportTcp);
    user_handle_t handle = {.generation = authenticationclientUsersGeneration(ts->auth_client_tunnel), .user_id = 42};
    lineAddUser(line, &handle, NULL, NULL);
    return line;
}

line_t *authTestControllerOpen(tunnel_t *controller)
{
    line_t *line = controllerCreateLine(controller);
    tunnelNextUpstreamInit(controller->prev, line);
    return line;
}

void authTestControllerPayload(tunnel_t *controller, line_t *line)
{
    sbuf_t *b = bufferpoolGetSmallBuffer(lineGetBufferPool(line));
    sbufSetLength(b, 1);
    sbufGetMutablePtr(b)[0] = 42;
    tunnelUpstreamPayload(controller, line, b);
}

void authTestControllerSweep(tunnel_t *controller)
{
    wtimer_t *timer = wtimerAdd(getWorkerLoop(0), usercontrollerSweepTimerCallback, 1000, 1);
    require(timer != NULL, "controller sweep timer");
    weventSetUserData(timer, controller);
    usercontrollerSweepTimerCallback(timer);
    weventSetUserData(timer, NULL);
    wtimerDelete(timer);
}

void authTestControllerWatchPolicy(tunnel_t *controller)
{
    usercontroller_tstate_t *ts = tunnelGetState(controller);
    ts->sweep_interval_ms       = 60000;
    usercontrollerTunnelOnStart(controller);
}

void authTestControllerDestroy(tunnel_t *controller)
{
    usercontroller_tstate_t *ts = tunnelGetState(controller);
    if (ts->policy_listener.owner != NULL)
    {
        usercontrollerTunnelOnQuiesceRequest(controller, wwLifecycleProcessShutdown());
        usercontrollerTunnelOnWorkerQuiesce(controller, 0, wwLifecycleProcessShutdown());
        for (wid_t wid = 0; wid < ts->worker_count; ++wid)
            require(atomicLoadU64(&ts->worker_states[wid].recheck_id) == 0, "worker cancellation retained a recheck");
    }
    for (wid_t wid = 0; wid < ts->worker_count; ++wid)
        require(ts->worker_states[wid].line_count == 0, "controller retained line references");
    twfChainDestroy(controller->chain);
    tunnelDestroy(controller->prev);
    tunnelDestroy(controller->next);
    usercontrollerTunnelDestroy(controller, wwLifecycleProcessShutdown());
}

static void controllerTraceReset(void)
{
    memoryZero(delivered, sizeof(delivered));
    frames         = 0;
    owner_finishes = datagram_borrower_finishes = 0;
    close_in_payload = close_in_resume = false;
    check_resume_progress              = false;
}

static void controllerSend(tunnel_t *t, line_t *l, unsigned length, uint8_t mark, bool upstream)
{
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(l), length, 0);
    sbufSetLength(buf, length);
    if (length != 0)
        memset(sbufGetMutablePtr(buf), mark, length);
    if (upstream)
        tunnelUpstreamPayload(t, l, buf);
    else
        tunnelDownstreamPayload(t, l, buf);
}

static void controllerClose(tunnel_t *t, line_t *l)
{
    if (lineIsAlive(l))
        tunnelCloseFrom(t->next, l);
    require(! lineIsAlive(l), "borrowed controller close did not reach line owner");
    twfReleaseObservedLine(l);
}

static user_stat_t controllerStats(tunnel_t *auth)
{
    user_handle_t handle = {.generation = authenticationclientUsersGeneration(auth), .user_id = 42};
    user_stat_t   stats;
    require(authenticationclientUserGetStats(auth, &handle, &stats), "controller account stats");
    return stats;
}

static void controllerPolicy(tunnel_t *auth, uint64_t up, uint64_t down, uint64_t quota)
{
    user_update_t update     = {.mask    = kUserUpdateLimit | kUserUpdateStats | kUserUpdateTimeInfo | kUserUpdateEnabled,
                                .enabled = true};
    update.limit.bandwidth.u = up;
    update.limit.bandwidth.d = down;
    update.limit.traffic.u   = quota;
    update.limit.traffic.d   = quota;
    authTestControllerUpdateUser(auth, &update);
}

static void controllerConsumerPressure(tunnel_t *t, line_t *l, bool upstream, bool pause)
{
    tunnel_t *consumer = upstream ? t->next : t->prev;
    if (pause)
        tunnelHoldPressure(consumer, l, upstream);
    else
        tunnelReleaseInput(consumer, l, upstream);
}

static void controllerRelayPressure(tunnel_t *auth, bool upstream)
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    tunnel_t *t    = authTestControllerCreate(auth);
    line_t   *line = twfObservedLine(t->prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(t->prev, line);
    controllerConsumerPressure(t, line, upstream, true);
    controllerConsumerPressure(t, line, upstream, true);
    require(producerPaused(t, line, upstream) && ! lineRunnableEventCount(line),
            "pressure should propagate without events");
    const user_handle_t user = {.generation = authenticationclientUsersGeneration(auth), .user_id = 42};
    lineAddUser(line, &user, NULL, NULL);
    require(usercontrollerTunnelTryManageLine(t, line) == kUserAdmissionOk, "late stream promotion under pressure");
    controllerConsumerPressure(t, line, upstream, true);
    require(producerPaused(t, line, upstream), "unlimited stream lost pressure");
    controllerPolicy(auth, 100, 100, 0);
    controllerConsumerPressure(t, line, upstream, true);
    controllerSend(t, line, 1, 'a', upstream);
    require(producerPaused(t, line, upstream) && ! frames && tunnelInputHeld(t, line, upstream),
            "finite stream lost the received hold");
    controllerConsumerPressure(t, line, upstream, false);
    controllerConsumerPressure(t, line, upstream, false);
    require(! producerPaused(t, line, upstream) && frames == 1 && frame_marks[0] == 'a',
            "finite stream left a stale hold or lost its pending grant");
    controllerPolicy(auth, 0, 0, 0);
    controllerConsumerPressure(t, line, upstream, false);
    require(! producerPaused(t, line, upstream), "returning to unlimited bandwidth left a stale hold");
    controllerClose(t, line);
    authTestControllerDestroy(t);
}

#if defined(AUTHENTICATION_SYNC_HAVE_PROXY)
#include "authentication_sync_upload.h"
#endif

static size_t controllerDatagramAllowance(tunnel_t *t, line_t *l, size_t *charge)
{
    usercontroller_lstate_t   *ls     = usercontrollerGetLineState(t, l);
    const buffer_budget_cost_t limits = bufferbudgetGetLimits(&ls->budget);
    const buffer_budget_cost_t used   = bufferbudgetGetUsage(&ls->budget);
    require(used.bytes == 0 && used.charge == 0, "datagram allowance fixture retained earlier input");
    buffer_pool_fit_t fit;
    require(bufferpoolQueryBestFit(lineGetBufferPool(l), 1, 0, &fit), "datagram fixture allocation geometry");
    // A whole datagram reserves the same allocation at all three budget levels.
    *charge            = fit.allocation_charge;
    const size_t count = min(limits.bytes, limits.charge / *charge);
    require(count > 256 && count + 1 <= ARRAY_SIZE(frame_lengths),
            "datagram fixture must exceed the former count cap within trace capacity");
    return count;
}

static void controllerSealedDatagram(tunnel_t *auth, bool upstream, bool held)
{
    /* Finish waits behind opposite input. Release a departed destination's
     * turn before the next refill, even when pressure must be withdrawn. */
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, 100, 100, 0);
    tunnel_t *a                                                         = authTestControllerCreate(auth);
    ((usercontroller_tstate_t *) tunnelGetState(a))->fixed_payload_mode = kUserControllerPayloadDatagram;
    line_t *first                                                       = authTestControllerOpen(a);
    line_t *second                                                      = authTestControllerOpen(a);
    if (held)
        controllerConsumerPressure(a, first, upstream, true);
    controllerSend(a, first, 11, 'x', upstream);
    usercontroller_direction_t *output = &usercontrollerGetLineState(a, first)->directions[! upstream];
    require(output->ticket && (held || tunnelWakeIsTimer(&output->shaper.pacing)),
            "datagram must retain an unspent turn");
    (upstream ? tunnelHoldDownstreamInput : tunnelHoldUpstreamInput)(a, first);
    controllerSend(a, first, 1, 'r', ! upstream);
    tunnelCloseFrom(upstream ? a->next : a->prev, first);
    require(lineCanStartWork(first, a) && tunnelReceiverPayloadPending(a, first, ! upstream) &&
                ! producerPaused(a, first, upstream),
            "datagram withdrawal crossed the parked Finish");
    controllerSend(a, second, 10, 'b', upstream);
    require(frames == 1 && frame_marks[0] == 'b' && ! output->ticket && ! tunnelWakePending(&output->shaper.pacing),
            "a departed datagram consumer kept the live line's fair turn");
    (upstream ? tunnelReleaseDownstreamInput : tunnelReleaseUpstreamInput)(a, first);
    const user_stat_t stats = controllerStats(auth);
    require(! lineIsAlive(first) && ! first->aborting && frames == 2 && frame_marks[1] == 'r' &&
                stats.traffic.u == delivered[0] && stats.traffic.d == delivered[1],
            "datagram withdrawal lost the surviving reply or charged a drop");
    twfReleaseObservedLine(first);
    controllerClose(a, second);
    authTestControllerDestroy(a);
}

static void controllerDatagramDuringHold(tunnel_t *t, line_t *line, bool upstream, uint8_t mark)
{
    // Both changes finish before the worker can run its pressure decision.
    wloopEnterOperation();
    controllerConsumerPressure(t, line, upstream, true);
    controllerSend(t, line, 1, mark, upstream);
    controllerConsumerPressure(t, line, upstream, false);
    wloopLeaveOperation(getWorkerLoop(lineGetWID(line)));
}

static void controllerDatagramPressureCases(tunnel_t *auth, void (*advance)(unsigned))
{
    for (unsigned direction = 0; direction < 2; ++direction)
    {
        const bool upstream = direction == 0;
        controllerTraceReset();
        controllerPolicy(auth, 0, 0, 0);
        controllerPolicy(auth, 1000, 1000, 0);
        tunnel_t *a                                                         = authTestControllerCreate(auth);
        ((usercontroller_tstate_t *) tunnelGetState(a))->fixed_payload_mode = kUserControllerPayloadDatagram;
        line_t *first                                                       = authTestControllerOpen(a);
        controllerSend(a, first, 100, 'b', upstream);
        require(delivered[direction] == 100, "datagram initial burst");
        size_t       charge;
        const size_t allowance = controllerDatagramAllowance(a, first, &charge);
        for (size_t i = 0; i + 1 < allowance; ++i)
            controllerSend(a, first, 1, 'q', upstream);
        // A final in-flight datagram fits. Its writer retry restores the ticket.
        controllerDatagramDuringHold(a, first, upstream, 'q');
        usercontroller_lstate_t *ls = usercontrollerGetLineState(a, first);
        require(trafficshaperPending(&ls->directions[direction].shaper) == allowance &&
                    tunnelWakeIsTimer(&ls->directions[direction].shaper.pacing) &&
                    ! tunnelRetryPending(a, first, upstream),
                "accepted datagram failed to return to its credit timer");
        controllerSend(a, first, 1, 'x', upstream);
        // With the queue full, a refused arrival in the same sequence
        // must leave the accepted FIFO eligible to drain on its timer.
        controllerDatagramDuringHold(a, first, upstream, 'x');
        require(lineIsAlive(first) && trafficshaperPending(&ls->directions[direction].shaper) == allowance &&
                    ls->budget.used.bytes == allowance && ls->budget.used.charge == allowance * charge &&
                    ls->budget.limits.charge - ls->budget.used.charge < charge && ! producerPaused(a, first, upstream),
                "local datagram backlog must admit up to its bound without pausing the producer");
        user_stat_t stats = controllerStats(auth);
        require((upstream ? stats.traffic.u : stats.traffic.d) == 100, "retained or overflow datagram charged quota");
        controllerPolicy(auth, 0, 0, 0);
        advance(100);
        for (size_t i = 0; i < allowance; ++i)
            advance(0);
        require(frames == allowance + 1 && delivered[direction] == allowance + 100 &&
                    ! producerPaused(a, first, upstream),
                "datagram drain lost accepted packets or retained a producer hold");
        for (unsigned i = 1; i < frames; ++i)
            require(frame_lengths[i] == 1 && frame_marks[i] == 'q', "overflow changed the accepted datagram FIFO");
        require(trafficshaperPending(&ls->directions[direction].shaper) == 0 && ls->directions[direction].ticket == 0 &&
                    ls->budget.used.bytes == 0 && ls->budget.used.charge == 0,
                "final datagram handoff retained its waiter or buffer budget");
        controllerClose(a, first);
        authTestControllerDestroy(a);

        /* An external consumer hold still gates this queue and yields its fair
         * turn. Releasing that hold must notify the producer despite backlog. */
        controllerTraceReset();
        controllerPolicy(auth, 100, 100, 0);
        a                                                                   = authTestControllerCreate(auth);
        tunnel_t *b                                                         = authTestControllerCreate(auth);
        ((usercontroller_tstate_t *) tunnelGetState(a))->fixed_payload_mode = kUserControllerPayloadDatagram;
        ((usercontroller_tstate_t *) tunnelGetState(b))->fixed_payload_mode = kUserControllerPayloadDatagram;
        first                                                               = authTestControllerOpen(a);
        line_t *second                                                      = authTestControllerOpen(b);
        controllerSend(a, first, 11, 'a', upstream);
        ls                        = usercontrollerGetLineState(a, first);
        traffic_shaper_t *pending = &ls->directions[direction].shaper;
        require(tunnelNotifyPending(a, first, upstream, kNotifyPressure) && tunnelWakeIsTimer(&pending->pacing),
                "an eligible shared ticket missed a credit wait");
        controllerConsumerPressure(a, first, upstream, true);
        require(! tunnelWakeIsTimer(&pending->pacing) && ! tunnelNotifyPending(a, first, upstream, kNotifyPressure) &&
                    tunnelRetryPending(a, first, upstream),
                "a held shared ticket kept its rate timer or lost its writer");
        controllerConsumerPressure(a, first, upstream, true);
        controllerSend(b, second, 10, 'b', upstream);
        advance(1000);
        require(frames == 1 && frame_marks[0] == 'b' && delivered[direction] == 10 &&
                    producerPaused(a, first, upstream),
                "consumer pressure failed to gate datagrams, yield its fair turn, or forward producer pressure");
        ls = usercontrollerGetLineState(a, first);
        require(! tunnelWakePending(&ls->directions[direction].shaper.pacing),
                "externally paused datagrams must not poll for credit");
        waitForProducer(a, first, upstream);
        check_resume_progress = true;
        controllerConsumerPressure(a, first, upstream, false);
        require(! check_resume_progress && ! producerPaused(a, first, upstream),
                "producer did not retry while datagrams remained queued");
        advance(0);
        advance(100);
        require(frames == 2 && frame_lengths[1] == 11 && frame_marks[1] == 'a' && delivered[direction] == 21 &&
                    ! producerPaused(a, first, upstream) && ls->directions[direction].ticket == 0,
                "resumed datagram did not drain whole and settle its final ticket without extra pressure");
        controllerClose(a, first);
        controllerClose(b, second);
        authTestControllerDestroy(a);
        authTestControllerDestroy(b);

        controllerSealedDatagram(auth, upstream, true);
        controllerSealedDatagram(auth, upstream, false);

        /* A producer retry can close while the shaper retains datagrams.
         * The queued packet is discarded without charging or a later callback. */
        controllerTraceReset();
        controllerPolicy(auth, 0, 0, 0);
        controllerPolicy(auth, 100, 100, 0);
        a                                                                   = authTestControllerCreate(auth);
        ((usercontroller_tstate_t *) tunnelGetState(a))->fixed_payload_mode = kUserControllerPayloadDatagram;
        first                                                               = authTestControllerOpen(a);
        controllerSend(a, first, 11, 'c', upstream);
        controllerConsumerPressure(a, first, upstream, true);
        advance(1000);
        waitForProducer(a, first, upstream);
        check_resume_progress = close_in_resume = true;
        controllerConsumerPressure(a, first, upstream, false);
        require(! check_resume_progress && ! close_in_resume && ! lineIsAlive(first),
                "datagram consumer release close reentry did not settle the line");
        twfReleaseObservedLine(first);
        authTestControllerDestroy(a);
        advance(0);
        stats = controllerStats(auth);
        require(frames == 0 && stats.traffic.u == 0 && stats.traffic.d == 0,
                "closing on retry delivered or charged discarded datagrams");
    }
}

static void controllerFinalDrain(tunnel_t *auth, void (*advance)(unsigned), bool large, bool writer_wait)
{
    controllerTraceReset();
    const unsigned expected = large ? kUserBandwidthStreamQuantum : 3U;
    controllerPolicy(auth, 1, 1, expected);
    tunnel_t *t     = authTestControllerCreate(auth);
    t->prev->fnFinishD = recordFinish;
    line_t *source  = twfObservedLine(t->prev);
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(source), kAddressContextTransportTcp);
    tunnelNextUpstreamInit(t->prev, source);
    const user_handle_t handle = {.generation = authenticationclientUsersGeneration(auth), .user_id = 42};
    lineAddUser(source, &handle, NULL, NULL);
    require(usercontrollerTunnelTryManageLine(t, source) == kUserAdmissionOk, "late stream promotion before close");
    if (writer_wait)
        controllerConsumerPressure(t, source, false, true);
    const unsigned first_length = expected + (large ? 3U : 0U);
    sbuf_t        *buf          = bufferpoolGetBestFit(lineGetBufferPool(source), first_length, 0);
    memset(sbufAppendSpaceInPlace(buf, expected), 'a', expected);
    if (large)
        sbufAppendBytesInPlace(buf, "def", 3);
    tunnelPrevDownstreamPayload(t->next, source, buf);
    require(tunnelInputBytes(t, source, false) == first_length && tunnelRetryPending(t, source, false) == writer_wait &&
                controllerStats(auth).traffic.d == 0,
            "a writer or credit wait moved the cursor or charged bytes before close");
    observed_finishes = 0;
    tunnelCloseFrom(t->next, source);
    require(! lineIsAlive(source) && source->aborting == large && observed_finishes == ! large &&
                delivered[1] == expected && frames == 1 && frame_marks[0] == 'a' &&
                controllerStats(auth).traffic.d == expected,
            "downstream Finish must abort only if the quota-ending slice leaves required bytes");
    twfReleaseObservedLine(source);
    advance(1000);
    require(frames == 1 && controllerStats(auth).traffic.d == expected,
            "late work delivered or charged the discarded suffix");
    authTestControllerDestroy(t);
}

static void controllerFinishWithFullSharedBudget(tunnel_t *auth)
{
    controllerTraceReset();
    controllerPolicy(auth, 1, 1, 0);
    tunnel_t *t    = authTestControllerCreate(auth);
    line_t   *line = authTestControllerOpen(t);
    controllerConsumerPressure(t, line, true, true);
    controllerConsumerPressure(t, line, false, true);
    controllerSend(t, line, 32768, 'a', true);

    // Fill the WW data budget across both directions. The first final
    // slice fits only after releasing the reply to the departed sender.
    controllerSend(t, line, 32768, 'b', false);
    const size_t    total = lineInputCost(line, true).charge + lineInputCost(line, false).charge;
    buffer_budget_t shared;
    bufferbudgetInit(&shared, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = total});
    require(! frames && total && lineTryRebindBudget(t->prev, line, true, &shared, SIZE_MAX) &&
                lineTryRebindBudget(t->prev, line, false, &shared, SIZE_MAX) && shared.used.charge == total,
            "fixture must have a full WW budget before either final write");
    t->next->fnFinishU = recordFinish;
    observed_finishes = 0;
    tunnelCloseFrom(t->prev, line);
    user_stat_t stats = controllerStats(auth);
    require(! lineIsAlive(line) && observed_finishes == 1 && frames == 2 && delivered[0] == 32768 &&
                delivered[1] == 0 && stats.traffic.u == 32768 && stats.traffic.d == 0,
            "queued bytes for the finished sender prevented the surviving stream from flushing");
    bufferbudgetAssertEmpty(&shared);
    twfReleaseObservedLine(line);
    authTestControllerDestroy(t);
}

static void controllerInterruptedFinish(tunnel_t *auth, void (*advance)(unsigned), bool disabled)
{
    controllerTraceReset();
    controllerPolicy(auth, 1, 1, 0);
    tunnel_t *t    = authTestControllerCreate(auth);
    line_t   *line = authTestControllerOpen(t);
    controllerConsumerPressure(t, line, true, true);
    controllerSend(t, line, disabled ? 8 : kUserBandwidthStreamQuantum + 3, 'a', true);
    if (disabled)
    {
        user_update_t update = {.mask = kUserUpdateEnabled, .enabled = false};
        authTestControllerUpdateUser(auth, &update);
    }
    else
        t->next->fnPayloadU = finishReceiverDuringPayload;
    t->next->fnFinishU = recordFinish;
    observed_finishes = 0;
    tunnelCloseFrom(t->prev, line);
    require(! lineIsAlive(line) && ! observed_finishes && (! disabled || line->aborting),
            "source Finish was reflected or receiver received the wrong number of closes");
    require(frames == (disabled ? 0U : 1U) && (disabled || frame_marks[0] == 'a') &&
                controllerStats(auth).traffic.u == (disabled ? 0U : kUserBandwidthStreamQuantum),
            "stream Finish forwarded or charged a buffer after peer close or account refusal");
    twfReleaseObservedLine(line);
    advance(1000);
    authTestControllerDestroy(t);
}

static void retireReceiver(tunnel_t *receiver, line_t *line)
{
    tunnelCloseFrom(receiver, line);
}

static input_result_t submitPastRetiredReceiver(tunnel_t *producer, line_t *line, input_t *input)
{
    sbuf_t *trigger = inputTake(input);
    lineReuseBuffer(line, trigger);
    const bool upstream   = producer->prev == NULL;
    tunnel_t  *controller = upstream ? producer->next : producer->prev;
    tunnel_t  *receiver   = upstream ? controller->next : controller->prev;
    if (upstream)
        tunnelNextUpstreamInit(producer, line);
    if (close_in_payload)
        controllerSend(controller, line, 2, 'x', upstream);
    require(! lineTunnelIsAttached(line, receiver) && lineCanStartWork(line, controller) &&
                lineRunnableEventCount(line) == 1,
            "expected receiver retirement before reverse Finish");
    controllerSend(controller, line, 3, 'y', upstream);
    return kInputReady;
}

static void controllerRetiredReceiver(tunnel_t *auth, bool upstream, bool in_init, uint64_t rate)
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, rate, rate, 0);
    tunnel_t *t      = authTestControllerCreate(auth);
    close_in_payload = ! in_init;
    line_t *line;
    if (upstream)
    {
        line = controllerCreateLine(t);
        if (in_init)
            t->next->fnInitU = retireReceiver;
        t->prev->fnPayloadU = submitPastRetiredReceiver;
        tunnelUpstreamPayload(t->prev, line, bufferpoolGetSmallBuffer(lineGetBufferPool(line)));
    }
    else
    {
        line              = authTestControllerOpen(t);
        t->next->fnPayloadD = submitPastRetiredReceiver;
        t->next->fnFinishU = finished;
        tunnelDownstreamPayload(t->next, line, bufferpoolGetSmallBuffer(lineGetBufferPool(line)));
    }
    const uint64_t bytes = in_init ? 0 : 2;
    user_stat_t    stats = controllerStats(auth);
    require(! lineIsAlive(line) && owner_finishes == 1 && frames == ! in_init && delivered[! upstream] == bytes &&
                (in_init || frame_marks[0] == 'x'),
            "retired receiver accepted more input or missed Finish");
    TEST_EQUAL_UINT(TEST_FAILURE_EXIT, stats.traffic.u, upstream ? bytes : 0, "charged retired upstream receiver");
    TEST_EQUAL_UINT(TEST_FAILURE_EXIT, stats.traffic.d, upstream ? 0 : bytes, "charged retired downstream receiver");
    twfReleaseObservedLine(line);
    authTestControllerDestroy(t);
}

/* Queue empty payloads at the receiver to end the turn directly after
 * submission. The last marker can retire the receiver before the grant. */
static unsigned markers;
static bool     retire_at_marker;

static input_result_t receiveGrant(tunnel_t *receiver, line_t *line, input_t *input)
{
    sbuf_t *payload = inputTake(input);
    if (sbufGetLength(payload))
    {
        consumeBuffer(receiver, line, payload);
        return kInputReady;
    }
    lineReuseBuffer(line, payload);
    if (++markers == kTunnelDispatchQuantum && retire_at_marker)
        retireReceiver(receiver, line);
    return kInputReady;
}

static void queueControllerGrant(tunnel_t *owner, line_t *line)
{
    tunnel_t *controller = owner->next;
    for (unsigned i = 1; i < kTunnelDispatchQuantum; ++i)
        tunnelUpstreamPayload(controller->next, line, bufferpoolGetSmallBuffer(lineGetBufferPool(line)));
    controllerSend(controller, line, 3, 'q', true);
    tunnelUpstreamPayload(controller->next, line, bufferpoolGetSmallBuffer(lineGetBufferPool(line)));
}

static void controllerDeferredGrant(tunnel_t *auth, void (*advance)(unsigned), bool retire, bool revoke)
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, 100, 0, 2);
    tunnel_t *t     = authTestControllerCreate(auth);
    line_t   *line  = authTestControllerOpen(t);
    t->prev->fnEstD = queueControllerGrant;
    markers             = 0;
    retire_at_marker    = retire;
    t->next->fnPayloadU = receiveGrant;
    tunnelDownstreamEst(t->prev, line);
    TEST_EQUAL_UINT(
        TEST_FAILURE_EXIT, controllerStats(auth).traffic.u, 0, "FIFO admission spent quota before delivery");
    require(lineRunnableEventCount(line) == 2 && markers == kTunnelDispatchQuantum - 1 && lineCanStartWork(line, t) &&
                frames == 0,
            "controller closed or bypassed the older work before the grant");
    if (revoke)
    {
        user_update_t update = {.mask = kUserUpdateEnabled, .enabled = false};
        authTestControllerUpdateUser(auth, &update);
    }
    advance(0);
    const bool accepted = ! retire && ! revoke;
    require(! lineIsAlive(line) && owner_finishes == (unsigned) retire && line->aborting == ! retire &&
                frames == (unsigned) accepted && delivered[0] == (accepted ? 3U : 0U) &&
                controllerStats(auth).traffic.u == delivered[0],
            "queued quota grant failed to settle at eligible delivery");
    if (retire)
    {
        user_handle_t handle = {.generation = authenticationclientUsersGeneration(auth), .user_id = 42};
        require(authenticationclientUserBandwidthPreview(auth, &handle, kUserBandwidthUpload, 0, 10, false).grant == 10,
                "canceled grant consumed rate credit");
    }
    twfReleaseObservedLine(line);
    authTestControllerDestroy(t);
}

typedef enum
{
    kFinishAll,
    kFinishLostReceiver,
    kFinishRevokeBefore,
    kFinishRevokeBetween,
    kFinishQuotaAtPrefix,
} finish_outcome_t;

static input_result_t blockAfterPrefix(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    consumeBuffer(t, line, buf);
    tunnelHoldDownstreamInput(t, line);
    return kInputReady;
}

static void controllerDeferredFinish(tunnel_t *auth, void (*advance)(unsigned), finish_outcome_t outcome)
{
    controllerTraceReset();
    const unsigned prefix  = kUserBandwidthStreamQuantum;
    const bool     retire  = outcome == kFinishLostReceiver;
    const bool     revoked = outcome == kFinishRevokeBefore || outcome == kFinishRevokeBetween;
    const bool     failed  = revoked || outcome == kFinishQuotaAtPrefix;
    controllerPolicy(auth, 1, 1, outcome == kFinishQuotaAtPrefix ? prefix : prefix + 4);
    tunnel_t *t    = authTestControllerCreate(auth);
    line_t   *line = authTestControllerOpen(t);
    tunnelHoldDownstreamInput(t->prev, line);
    sbuf_t *buf = bufferpoolGetBestFit(lineGetBufferPool(line), kUserBandwidthStreamQuantum + 3, 0);
    memset(sbufAppendSpaceInPlace(buf, kUserBandwidthStreamQuantum), 'a', kUserBandwidthStreamQuantum);
    sbufAppendBytesInPlace(buf, "bbb", 3);
    tunnelPrevDownstreamPayload(t->next, line, buf);
    tunnelCloseFrom(t->next, line);
    require(lineIsAlive(line) && ! lineTunnelIsAttached(line, t) && ! lineRunnableEventCount(line) && ! frames &&
                lineQueuedPayloadCount(line, false) == 2 && line->backlog_count == 3,
            "terminal output did not outlive the controller");
    TEST_EQUAL_UINT(TEST_FAILURE_EXIT, controllerStats(auth).traffic.d, 0, "charged queued terminal bytes");
    if (outcome == kFinishRevokeBetween)
    {
        t->prev->fnPayloadD = blockAfterPrefix;
        tunnelReleaseDownstreamInput(t->prev, line);
        require(frames == 1 && delivered[1] == prefix && lineQueuedPayloadCount(line, false) == 1 &&
                    ! lineRunnableEventCount(line) && ! owner_finishes,
                "second final download grant crossed a renewed gate");
        t->prev->fnPayloadD = consumed;
    }
    if (revoked)
    {
        user_update_t disabled = {.mask = kUserUpdateEnabled, .enabled = false};
        authTestControllerUpdateUser(auth, &disabled);
    }
    if (retire)
        tunnelCloseFrom(t->prev, line);
    else
        tunnelReleaseDownstreamInput(t->prev, line);
    advance(0);
    const unsigned expected = retire || outcome == kFinishRevokeBefore ? 0U : failed ? 1U : 2U;
    require(! lineIsAlive(line) && line->aborting == failed && owner_finishes == (outcome == kFinishAll) &&
                frames == expected && (! expected || (frame_marks[0] == 'a' && frame_lengths[0] == prefix)) &&
                (expected < 2 || (frame_marks[1] == 'b' && frame_lengths[1] == 3)) &&
                delivered[1] == (expected == 0   ? 0
                                 : expected == 1 ? prefix
                                                 : prefix + 3) &&
                controllerStats(auth).traffic.d == delivered[1],
            "terminal grant was charged without handoff or lost FIFO order");
    authTestControllerCheckReleased(auth);
    twfReleaseObservedLine(line);
    authTestControllerDestroy(t);
}

/* A receiver closing in the permitted crossing slice seals the opposite
 * edge. Its reverse Finish cannot prove that the producer has ended. */
static void controllerOppositeFinish(tunnel_t *auth, bool upstream)
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 3);
    tunnel_t *t        = authTestControllerCreate(auth);
    line_t   *line     = authTestControllerOpen(t);
    t->next->fnFinishU = finished;
    close_in_payload   = true;
    controllerSend(t, line, 3, 'q', upstream);
    const user_stat_t stats = controllerStats(auth);
    require(! lineIsAlive(line) && line->aborting && ! close_in_payload && frames == 1 && ! owner_finishes &&
                delivered[! upstream] == 3 && stats.traffic.u == delivered[0] && stats.traffic.d == delivered[1],
            "a receiver Finish authorized a quota-ending grant from an open producer");
    authTestControllerCheckReleased(auth);
    twfReleaseObservedLine(line);
    authTestControllerDestroy(t);
}

static void queueControllerStartup(tunnel_t *owner, line_t *line)
{
    tunnelNextUpstreamInit(owner, line);
    controllerSend(owner->next, line, 2, 'x', true);
    require(! lineTunnelIsAttached(line, owner->next) && lineRunnableEventCount(line) == 1 &&
                line->backlog_count == 2 && tunnelReceiverPayloadPending(owner->next, line, true),
            "startup did not queue Init and input in order");
}

static void controllerQueuedStartup(tunnel_t *auth)
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    tunnel_t *t     = authTestControllerCreate(auth);
    line_t   *line  = controllerCreateLine(t);
    t->prev->fnEstD = queueControllerStartup;
    tunnelDownstreamEst(t->prev, line);
    require(lineIsAlive(line) && frames == 1 && delivered[0] == 2 && controllerStats(auth).traffic.u == 2,
            "valid queued Init discarded or mischarged startup input");
    controllerClose(t, line);
    authTestControllerDestroy(t);
}

static void controllerBlockedOutput(tunnel_t *auth, void (*advance)(unsigned), bool upstream)
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, 100, 100, 0);
    tunnel_t *a = authTestControllerCreate(auth), *b = authTestControllerCreate(auth);
    line_t   *first = authTestControllerOpen(a), *second = authTestControllerOpen(b);
    if (upstream)
        tunnelHoldUpstreamInput(a->next, first);
    else
        tunnelHoldDownstreamInput(a->prev, first);
    controllerSend(a, first, 11, 'a', upstream);
    advance(0);
    usercontroller_lstate_t *ls     = usercontrollerGetLineState(a, first);
    traffic_shaper_t        *shaper = &ls->directions[! upstream].shaper;
    require(! frames && producerPaused(a, first, upstream) && ! tunnelWakeIsTimer(&shaper->pacing) &&
                shaper->retained_cost.bytes == 11 && tunnelRetryPending(a, first, upstream) &&
                tunnelInputHeld(a, first, upstream) && ! tunnelPayloadPending(first, upstream),
            "a blocked delivery consumed a grant or left the shaper polling");
    // The consumer opens for input while keeping advisory pressure.
    controllerConsumerPressure(a, first, upstream, true);
    require(producerPaused(a, first, upstream) && ! tunnelWakePending(&shaper->pacing) &&
                tunnelRetryPending(a, first, upstream),
            "opening the input gate stole the writer turn under pressure");
    controllerSend(b, second, 10, 'b', upstream);
    controllerSend(a, first, 10, 'r', ! upstream);
    advance(0);
    require(frames == 2 && delivered[0] == 10 && delivered[1] == 10 && producerPaused(a, first, upstream),
            "a blocked shaper retained the user's fair turn or stopped the reverse direction");
    if (upstream)
        tunnelReleaseUpstreamInput(a->next, first);
    else
        tunnelReleaseDownstreamInput(a->prev, first);
    advance(1000);
    advance(1000);
    user_stat_t stats = controllerStats(auth);
    require(delivered[! upstream] == 21 && delivered[upstream] == 10 && ! producerPaused(a, first, upstream) &&
                stats.traffic.u == delivered[0] && stats.traffic.d == delivered[1] &&
                ! lineInputCost(first, upstream).charge,
            "a resumed grant lost delivery, accounting or producer release");
    controllerClose(a, first);
    controllerClose(b, second);
    authTestControllerDestroy(a);
    authTestControllerDestroy(b);
}

static void controllerSealedReply(tunnel_t *auth, void (*advance)(unsigned), bool upstream, bool held)
{
    const uint32_t close_ms = 25;
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, upstream ? 100 : 1, upstream ? 1 : 100, 0);
    tunnel_t *t                          = authTestControllerCreate(auth);
    t->next->fnFinishU                   = finished;
    line_t                     *line     = authTestControllerOpen(t);
    tunnel_t                   *consumer = upstream ? t->next : t->prev;
    usercontroller_direction_t *reply    = &usercontrollerGetLineState(t, line)->directions[upstream];
    controllerSend(t, line, 1, 'X', ! upstream); // Spend the one-byte reply burst.
    (upstream ? tunnelHoldUpstreamInput : tunnelHoldDownstreamInput)(consumer, line);
    controllerSend(t, line, 1, 'A', upstream);
    controllerSend(t, line, 1, 'B', upstream);
    require(delivered[upstream] == 1 && producerPaused(t, line, upstream) &&
                tunnelReceiverPayloadPending(t, line, upstream),
            "expected one delivered reply and a parked second write");

    // The consumer cannot resume the upload while its reply producer is paused.
    if (held)
    {
        controllerSend(t, line, 4096, 'R', ! upstream);
        controllerSend(t, line, 1, 'r', ! upstream); // Another in-flight reply parks in WW.
        require(reply->ticket && reply->shaper.pacing.timer &&
                    reply->shaper.pacing.timer->next_timeout > getHRTimeUs() + close_ms * 1000U &&
                    tunnelReceiverPayloadPending(t, line, ! upstream) && producerPaused(t, line, upstream) &&
                    producerPaused(t, line, ! upstream),
                "expected a live reply waiting for credit beyond the close deadline");
    }
    const uint32_t timeout       = GSTATE.line_close_timeout_ms;
    GSTATE.line_close_timeout_ms = close_ms;
    tunnelCloseFrom(upstream ? t->prev : t->next, line);
    GSTATE.line_close_timeout_ms = timeout;
    if (! held)
        controllerSend(t, line, 4096, 'R', ! upstream);
    advance(0);
    require(lineCanStartWork(line, t) && ! reply->ticket && ! reply->shaper.retained_cost.charge &&
                ! tunnelWakePending(&reply->shaper.pacing) && ! tunnelReceiverPayloadPending(t, line, ! upstream) &&
                ! producerPaused(t, line, ! upstream),
            "a sealed reply retained its ticket, queued input or producer hold");
    require(frames == 1 && ! owner_finishes && tunnelReceiverPayloadPending(t, line, upstream),
            "discarding the reply released the independent upload hold");

    (upstream ? tunnelReleaseUpstreamInput : tunnelReleaseDownstreamInput)(consumer, line);
    advance(0);
    const user_stat_t stats = controllerStats(auth);
    require(! lineIsAlive(line) && ! line->aborting && owner_finishes == 1 && frames == 3 && frame_marks[1] == 'A' &&
                frame_marks[2] == 'B' && delivered[! upstream] == 2 && delivered[upstream] == 1 &&
                stats.traffic.u == delivered[0] && stats.traffic.d == delivered[1],
            "a stale reply was charged or prevented the ordered upload and Finish");
    authTestControllerCheckReleased(auth);
    twfReleaseObservedLine(line);
    authTestControllerDestroy(t);
}

static void queueSharedGrant(void *context)
{
    const usercontroller_direction_t *direction = context;
    controllerSend(direction->tunnel, direction->line, 4, 'x', direction->upstream);
}

static void answerInit(tunnel_t *self, line_t *line)
{
    tunnelSetOpenFailureRole(self, line, kOpenFailureAnswer);
    tunnelNextUpstreamInit(self, line);
}

static void answerFinish(tunnel_t *self, line_t *line)
{
    require(tunnelOpenFailure(self, line) == kLineFailureSetup, "controller lost the opening result");
    ++observed_finishes;
}

static input_result_t rejectDuringGrant(tunnel_t *endpoint, line_t *line, input_t *input)
{
    consumeBuffer(endpoint, line, inputTake(input));
    require(tunnelTryRejectOpen(endpoint, line, kLineFailureSetup, 0), "setup rejection bypassed the controller");
    return kInputReady;
}

static void controllerRejectedOpen(tunnel_t *auth, bool quota)
{
    controllerTraceReset();
    observed_finishes = 0;
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, 100, 0, quota ? 2 : 32);
    tunnel_t *owner = tunnelCreate(NULL, 0, 0), *answer = tunnelCreate(NULL, 0, 0);
    tunnel_t *controller = controllerNode(auth), *endpoint = tunnelCreate(NULL, 0, 0);
    require(owner && answer && endpoint, "opening failure fixture allocation");
    owner->fnFinishD     = finished;
    answer->fnInitU      = answerInit;
    answer->fnFinishD    = answerFinish;
    endpoint->fnInitU    = initialized;
    endpoint->fnPayloadU = quota ? rejectDuringGrant : consumed;
    tunnelBind(owner, answer);
    tunnelBind(answer, controller);
    tunnelBind(controller, endpoint);
    twfChainCreate((tunnel_t *[]) {owner, answer, controller, endpoint}, 4, false);
    line_t             *line = twfObservedLine(owner);
    const user_handle_t user = {.generation = authenticationclientUsersGeneration(auth), .user_id = 42};
    addresscontextSetTransportOffer(lineGetDestinationAddressContext(line), kAddressContextTransportTcp);
    lineAddUser(line, &user, NULL, NULL);
    tunnelNextUpstreamInit(owner, line);

    // The first grant enters the receiver. A crossing grant requests Abort as the callback returns.
    controllerSend(controller, line, 2, 'a', true);
    if (! quota)
    {
        twf_payload_gate_t       gate = {0};
        usercontroller_lstate_t *ls   = usercontrollerGetLineState(controller, line);
        twfSubmitWhileBusy(&gate, endpoint, line, true, queueSharedGrant, &ls->directions[0]);
        const user_bandwidth_result_t held =
            authenticationclientUserBandwidthPreview(auth, &user, kUserBandwidthUpload, 0, 10, false);
        require(lineQueuedPayloadCount(line, true) == 1 && held.grant == 4,
                "second grant did not reserve four bytes behind the pending open");
        require(tunnelTryRejectOpen(endpoint, line, kLineFailureSetup, 0), "parked grant prevented setup rejection");
        require(authenticationclientUserBandwidthPreview(auth, &user, kUserBandwidthUpload, 0, 10, false).grant == 8,
                "setup rejection refunded the wrong grant");
    }
    require(! lineIsAlive(line) && line->aborting == quota && owner_finishes == (unsigned) ! quota &&
                observed_finishes == owner_finishes && frames == 1 && delivered[0] == 2 &&
                controllerStats(auth).traffic.u == 2,
            "opening failure changed committed traffic or overrode a quota abort");
    require(line->failure.cause == kLineFailureSetup &&
                line->failure.abort_cause == (quota ? kLineFailurePolicy : kLineFailureNone),
            "opening failure and quota abort lost their distinct causes");
    authTestControllerCheckReleased(auth);
    twfReleaseObservedLine(line);
    authTestControllerDestroy(controller);
    tunnelDestroy(owner);
}

static void controllerCancelSharedGrant(tunnel_t *auth, bool upstream)
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, 100, 100, 32);
    tunnel_t                        *t     = authTestControllerCreate(auth);
    line_t                          *first = authTestControllerOpen(t), *second = authTestControllerOpen(t);
    const user_handle_t              user = {.generation = authenticationclientUsersGeneration(auth), .user_id = 42};
    const user_bandwidth_direction_t flow = upstream ? kUserBandwidthUpload : kUserBandwidthDownload;
    twf_payload_gate_t               gate = {0};
    usercontroller_lstate_t         *ls   = usercontrollerGetLineState(t, first);
    twfSubmitWhileBusy(
        &gate, upstream ? t->next : t->prev, first, upstream, queueSharedGrant, &ls->directions[! upstream]);
    controllerSend(t, second, 6, 'y', upstream);
    controllerSend(t, first, 10, 'r', ! upstream);
    user_stat_t stats = controllerStats(auth);
    require(lineQueuedPayloadCount(first, upstream) == 1 && frames == 2 && delivered[! upstream] == 6 &&
                delivered[upstream] == 10 && stats.traffic.u == delivered[0] && stats.traffic.d == delivered[1] &&
                ! authenticationclientUserBandwidthPreview(auth, &user, flow, 0, 10, false).grant,
            "a parked grant lost its credit reservation or charged quota before delivery");

    tunnelCloseFrom(upstream ? t->prev : t->next, first);
    require(! lineTunnelIsAttached(first, t) && ! lineRunnableEventCount(first) && lineIsAlive(first),
            "parked grant did not survive controller retirement");
    tunnelCloseFrom(upstream ? t->next : t->prev, first);
    require(! lineIsAlive(first) && ! first->aborting &&
                authenticationclientUserBandwidthPreview(auth, &user, flow, 0, 10, false).grant == 4,
            "receiver loss failed to return exactly the canceled grant");
    controllerSend(t, second, 4, 'z', upstream);
    stats = controllerStats(auth);
    require(frames == 3 && frame_marks[0] == 'y' && frame_marks[1] == 'r' && frame_marks[2] == 'z' &&
                delivered[0] == 10 && delivered[1] == 10 && stats.traffic.u == 10 && stats.traffic.d == 10 &&
                ! authenticationclientUserBandwidthPreview(auth, &user, flow, 0, 10, false).grant,
            "canceled grant affected its sibling's quota or opposite-direction credit");
    twfReleaseObservedLine(first);
    controllerClose(t, second);
    authTestControllerCheckReleased(auth);
    authTestControllerDestroy(t);
}

static input_result_t holdChargedInput(tunnel_t *receiver, line_t *line, input_t *input)
{
    if (! inputIsRetry(input))
        return kInputBlocked; // The fixture supplies the independent resume or cancels the line.
    consumeBuffer(receiver, line, inputTake(input));
    return kInputReady;
}

static void controllerChargedEntry(tunnel_t *auth, bool cancel)
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 32);
    tunnel_t *t         = authTestControllerCreate(auth);
    t->next->fnPayloadU = holdChargedInput;
    line_t *line        = authTestControllerOpen(t);
    controllerSend(t, line, 4, 'x', true);
    require(! frames && controllerStats(auth).traffic.u == 4 && tunnelInputAwaitingResume(t->next, line, true) &&
                tunnelInputBytes(t->next, line, true) == 4 && ! lineQueuedPayloadCount(line, true),
            "first entry failed to charge the retained delivery");
    if (cancel)
    {
        tunnelFailLine(t->next, line);
        require(! lineIsAlive(line) && ! frames, "aborted receiver consumed retained input");
    }
    else
    {
        tunnelResumeInput(t->next, line, true);
        require(frames == 1 && delivered[0] == 4 && frame_marks[0] == 'x' && ! producerPaused(t, line, true),
                "resuming the receiver lost or repeated the retained delivery");
    }
    require(controllerStats(auth).traffic.u == 4 && ! lineInputCost(line, true).charge,
            "receiver retry or abort changed a committed charge or kept the buffer");
    controllerClose(t, line);
    authTestControllerDestroy(t);
}

static void controllerPacedQuota(tunnel_t *auth, void (*advance)(unsigned), bool upstream)
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, 100, 100, 3);
    tunnel_t *t    = authTestControllerCreate(auth);
    line_t   *line = authTestControllerOpen(t);
    controllerSend(t, line, 11, 'p', upstream);
    require(frames == 0 && controllerStats(auth).traffic.u == 0 && controllerStats(auth).traffic.d == 0,
            "waiting WW input was charged before receiving credit");
    advance(0);
    require(! lineIsAlive(line) && line->aborting && owner_finishes == 0 && frames == 1 && delivered[! upstream] == 10,
            "paced quota crossing did not deliver the granted prefix once");
    twfReleaseObservedLine(line);
    // The reserved continuation has zero delay. Stay before the unrelated
    // AuthenticationClient reconnect, which installs the server's policy.
    advance(0);
    user_stat_t stats = controllerStats(auth);
    require(frames == 1 && stats.traffic.u == delivered[0] && stats.traffic.d == delivered[1],
            "late continuation charged a discarded paced suffix");
    authTestControllerDestroy(t);
}

/* Refuse only the shaper's next obligation while normal dispatch is live.
 * Quiescing the worker would close admission before Payload could enter. */
static wloop_deferred_t *refused_continuation;

bool __real_wloopDefer(wloop_t *loop, wloop_deferred_t *item, WLoopDeferredFn run, void *userdata);
bool __wrap_wloopDefer(wloop_t *loop, wloop_deferred_t *item, WLoopDeferredFn run, void *userdata);
bool __wrap_wloopDefer(wloop_t *loop, wloop_deferred_t *item, WLoopDeferredFn run, void *userdata)
{
    if (item == refused_continuation)
    {
        refused_continuation = NULL;
        return false;
    }
    return __real_wloopDefer(loop, item, run, userdata);
}

static void controllerContinuationRefused(tunnel_t *auth)
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, 100, 0, 0);
    tunnel_t *t          = authTestControllerCreate(auth);
    line_t   *line       = authTestControllerOpen(t);
    refused_continuation = &usercontrollerGetLineState(t, line)->directions[0].shaper.pacing.deferred;
    controllerSend(t, line, 11, 'e', true);
    require(! refused_continuation && ! lineIsAlive(line) && line->aborting && ! frames && ! owner_finishes &&
                controllerStats(auth).traffic.u == 0,
            "required continuation refusal must abort without charging");
    authTestControllerCheckReleased(auth);
    twfReleaseObservedLine(line);
    authTestControllerDestroy(t);
}

static void controllerDeferredStop(tunnel_t *auth)
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, 100, 0, 0);
    tunnel_t *t     = authTestControllerCreate(auth);
    line_t   *line  = authTestControllerOpen(t);
    t->prev->fnEstD = queueControllerGrant;
    markers             = 0;
    retire_at_marker    = false;
    t->next->fnPayloadU = receiveGrant;
    tunnelDownstreamEst(t->prev, line);
    require(lineRunnableEventCount(line) == 2 && frames == 0, "missing grant at Stop");
    worker_t *worker = getCurrentWorker();
    tunnelDispatchQuiesce(worker);
    usercontrollerTunnelOnQuiesceRequest(t, wwLifecycleProcessShutdown());
    usercontrollerTunnelOnWorkerQuiesce(t, lineGetWID(line), wwLifecycleProcessShutdown());
    tunnelDispatchDrain(worker);
    user_handle_t handle = {.generation = authenticationclientUsersGeneration(auth), .user_id = 42};
    require(! lineIsAlive(line) && frames == 0 && controllerStats(auth).traffic.u == 0 &&
                authenticationclientUserBandwidthPreview(auth, &handle, kUserBandwidthUpload, 0, 10, false).grant == 10,
            "worker drain spent a canceled grant");
    twfReleaseObservedLine(line);
    authTestControllerDestroy(t);
}

static input_result_t receiveLargeGrant(tunnel_t *t, line_t *l, input_t *incoming)
{
    sbuf_t        *buf = inputTake(incoming);
    discard        t;
    static uint8_t expected[kUserBandwidthStreamQuantum];
    const unsigned length = sbufGetLength(buf);
    memorySet(expected, (uint8_t) (delivered[0] / sizeof(expected)), sizeof(expected));
    require(length && length <= sizeof(expected) - (delivered[0] % sizeof(expected)) &&
                memoryEqual(sbufGetRawPtr(buf), expected, length),
            "large grant lost input order");
    delivered[0] += length;
    lineReuseBuffer(l, buf);
    return kInputReady;
}

static void controllerLargeSharedQueue(tunnel_t *auth, void (*advance)(unsigned))
{
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, 10 * kUserBandwidthStreamQuantum, 0, 0);
    tunnel_t *controller = authTestControllerCreate(auth);
    line_t   *line       = authTestControllerOpen(controller);
    controllerSend(controller, line, kUserBandwidthStreamQuantum, 0, true);
    require(delivered[0] == kUserBandwidthStreamQuantum, "initial burst did not use all available credit");
    controllerTraceReset();
    controllerPolicy(auth, 256U << 20, 0, 0);
    controller->next->fnPayloadU = receiveLargeGrant;
    buffer_budget_t shared;
    bufferbudgetInit(&shared, (buffer_budget_cost_t) {.bytes = SIZE_MAX, .charge = 128U << 20});
    require(lineTryRebindBudget(controller->prev, line, true, &shared, 128U << 20), "large WW queue binding");
    for (unsigned i = 0; i <= (64U << 20) / kUserBandwidthStreamQuantum; ++i)
    {
        sbuf_t *buf = sbufCreateWithPadding(kUserBandwidthStreamQuantum, 64);
        memorySet(sbufAppendSpaceInPlace(buf, kUserBandwidthStreamQuantum), (uint8_t) i, kUserBandwidthStreamQuantum);
        tunnelNextUpstreamPayload(controller->prev, line, buf);
    }
    require(! delivered[0] && producerPaused(controller, line, true) &&
                tunnelInputBytes(controller, line, true) == kUserBandwidthStreamQuantum &&
                lineInputCost(line, true).bytes == (64U << 20) + kUserBandwidthStreamQuantum &&
                lineQueuedCost(line, true).bytes == (64U << 20) && ! lineRunnableEventCount(line),
            "large replay exhausted private storage instead of gating the controller");
    for (unsigned turn = 0; producerPaused(controller, line, true); ++turn)
    {
        require(turn < 512 && lineIsAlive(line), "large queue stalled or closed");
        advance(10);
    }
    require(delivered[0] == (64U << 20) + kUserBandwidthStreamQuantum &&
                controllerStats(auth).traffic.u == delivered[0] && ! producerPaused(controller, line, true) &&
                ! lineInputCost(line, true).charge,
            "large queue release lost data, leaked charge or double counted grants");
    controllerClose(controller, line);
    authTestControllerDestroy(controller);
    bufferbudgetAssertEmpty(&shared);
}

static void controllerSharedStreamLimit(tunnel_t *auth)
{
    controllerTraceReset();
    controllerPolicy(auth, 1, 1, 0);
    tunnel_t *t = authTestControllerCreate(auth);
    line_t   *lines[3];
    for (unsigned i = 0; i < 3; ++i)
        lines[i] = authTestControllerOpen(t);

    // Independent WW lines can each admit both directions. The account
    // sees four held MiB across them and must refuse a fifth allocation.
    for (unsigned i = 0; i < 2; ++i)
        for (unsigned up = 0; up < 2; ++up)
        {
            controllerConsumerPressure(t, lines[i], up, true);
            controllerSend(t, lines[i], kTunnelPayloadHandoffBytes, 'x', up);
            require(lineIsAlive(lines[i]) && tunnelInputBytes(t, lines[i], up) == kTunnelPayloadHandoffBytes &&
                        producerPaused(t, lines[i], up),
                    "shared budget refused an exact fit");
        }
    controllerConsumerPressure(t, lines[2], true, true);
    controllerSend(t, lines[2], 1, 'z', true);
    require(! lineIsAlive(lines[2]) && lines[2]->aborting && ! lineInputCost(lines[2], true).charge && ! frames &&
                ! controllerStats(auth).traffic.u && ! controllerStats(auth).traffic.d,
            "shared user exhaustion admitted or charged a fifth stream grant");
    for (unsigned i = 0; i < 2; ++i)
    {
        require(lineIsAlive(lines[i]), "user budget refusal aborted a sibling");
        tunnelFailLine(t, lines[i]);
        require(! lineInputCost(lines[i], true).charge && ! lineInputCost(lines[i], false).charge,
                "user budget cancellation left retained input");
    }
    for (unsigned i = 0; i < 3; ++i)
        twfReleaseObservedLine(lines[i]);
    authTestControllerCheckReleased(auth);
    authTestControllerDestroy(t);
}

void authTestControllerBandwidthCases(tunnel_t *auth, void (*advance)(unsigned))
{
    for (unsigned up = 0; up < 2; ++up)
    {
        controllerSealedReply(auth, advance, up, true);
        controllerSealedReply(auth, advance, up, false);
        controllerRelayPressure(auth, up);
    }
    controllerLargeSharedQueue(auth, advance);
    controllerSharedStreamLimit(auth);
    controllerBlockedOutput(auth, advance, true);
    controllerBlockedOutput(auth, advance, false);
    controllerCancelSharedGrant(auth, true);
    controllerCancelSharedGrant(auth, false);
    controllerRejectedOpen(auth, false);
    controllerRejectedOpen(auth, true);
    controllerChargedEntry(auth, false);
    controllerChargedEntry(auth, true);
    controllerQueuedStartup(auth);
    controllerRetiredReceiver(auth, true, true, 0);
    controllerRetiredReceiver(auth, true, false, 0);
    controllerRetiredReceiver(auth, false, false, 100);
    controllerDeferredGrant(auth, advance, true, false);
    controllerDeferredGrant(auth, advance, false, true);
    controllerDeferredGrant(auth, advance, false, false);
    for (finish_outcome_t outcome = kFinishAll; outcome <= kFinishQuotaAtPrefix; ++outcome)
        controllerDeferredFinish(auth, advance, outcome);
    controllerOppositeFinish(auth, true);
    controllerOppositeFinish(auth, false);
    controllerPacedQuota(auth, advance, true);
    controllerPacedQuota(auth, advance, false);
    controllerPolicy(auth, 0, 0, 0);
    /* Two controllers share one account burst. Physical callback direction and
     * user direction remain separate, and queued bytes are uncharged. */
    controllerTraceReset();
    controllerPolicy(auth, 100, 100, 0);
    tunnel_t *a = authTestControllerCreate(auth), *b = authTestControllerCreate(auth);
    line_t   *first = authTestControllerOpen(a), *second = authTestControllerOpen(b);
    controllerSend(a, first, 15, 'a', true);
    require(controllerStats(auth).traffic.u == 0, "queue admission charged traffic");
    advance(0);
    require(delivered[0] == 10 && controllerStats(auth).traffic.u == 10, "100ms upload burst");
    controllerSend(b, second, 3, 'b', true);
    controllerSend(a, first, 10, 'd', false);
    require(delivered[1] == 10 && controllerStats(auth).traffic.d == 10, "independent download burst");
    advance(100);
    require(delivered[0] <= 20, "two controllers multiplied the shared burst");
    advance(100);
    require(delivered[0] == 18 && controllerStats(auth).traffic.u == 18, "shared queues lost stream bytes");
    require(frame_marks[0] == 'a' && frame_marks[1] == 'd', "first eligible turns changed direction/order");
    controllerClose(a, first);
    controllerClose(b, second);
    authTestControllerDestroy(a);
    authTestControllerDestroy(b);

    /* Consumer pressure removes fair-turn eligibility while retaining costs.
     * The producer can close from its retry after the last write. */
    controllerTraceReset();
    controllerPolicy(auth, 100, 100, 0);
    advance(1000);
    a     = authTestControllerCreate(auth);
    first = authTestControllerOpen(a);
    controllerConsumerPressure(a, first, true, true);
    controllerConsumerPressure(a, first, true, true);
    controllerSend(a, first, 20, 'p', true);
    advance(1000);
    require(delivered[0] == 0 && controllerStats(auth).traffic.u == 0, "paused consumer received/charged queued bytes");
    controllerConsumerPressure(a, first, true, false);
    advance(0);
    require(delivered[0] == 10 && producerPaused(a, first, true), "local and external pressure were not combined");
    waitForProducer(a, first, true);
    close_in_resume = true;
    advance(100);
    advance(0);
    require(delivered[0] == 20 && ! lineIsAlive(first), "producer retry missed cleanup or drain progress");
    twfReleaseObservedLine(first);
    authTestControllerDestroy(a);

    /* The final delivery fills a dispatch turn. The source release
     * must observe the current consumer state. */
    controllerTraceReset();
    controllerPolicy(auth, 100, 100, 0);
    advance(1000);
    a     = authTestControllerCreate(auth);
    first = authTestControllerOpen(a);
    controllerSend(a, first, 11, 't', true);
    advance(0);
    require(delivered[0] == 10 && producerPaused(a, first, true), "did not retain a final stream byte");
    pause_after_yield = true;
    advance(100);
    advance(0);
    require(! pause_after_yield && delivered[0] == 11 && producerPaused(a, first, true),
            "early release ignored a renewed hold");
    controllerConsumerPressure(a, first, true, false);
    advance(0);
    require(! producerPaused(a, first, true), "external release failed to settle empty local hold");
    controllerClose(a, first);
    authTestControllerDestroy(a);

    /* Complete oversized datagrams earn credit after head activation; empty
     * datagrams retain their FIFO positions. New overflow input drops alone. */
    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 0);
    controllerPolicy(auth, 1, 1, 0);
    a                                                                   = authTestControllerCreate(auth);
    ((usercontroller_tstate_t *) tunnelGetState(a))->fixed_payload_mode = kUserControllerPayloadDatagram;
    first                                                               = controllerCreateLine(a);
    address_context_t *destination                                      = lineGetDestinationAddressContext(first);
    addresscontextDomainSetConstMem(destination, "peer.test", 9);
    addresscontextSetOnlyProtocol(destination, IP_PROTO_UDP);
    destination->port = 5555;
    tunnelNextUpstreamInit(a->prev, first);
    controllerSend(a, first, 3, 'x', true);
    controllerSend(a, first, 0, 0, true);
    controllerSend(a, first, 1, 'y', true);
    require(controllerStats(auth).traffic.u == 0, "retained datagram charged before earned release");
    advance(1999);
    require(delivered[0] == 0 && frames == 0, "oversized datagram escaped before complete earned credit");
    advance(1);
    advance(0);
    require(frames >= 2 && frame_lengths[0] == 3 && frame_marks[0] == 'x' && frame_lengths[1] == 0,
            "datagram split/merge or empty FIFO position");
    advance(1000);
    require(delivered[0] == 4 && frames == 3 && frame_marks[2] == 'y', "1 byte/s datagram progress");
    require(destination->domain && destination->domain_constant &&
                stringCompare(destination->domain, "peer.test") == 0 && destination->port == 5555 &&
                destination->proto_udp,
            "shaper changed the line's logical destination");
    controllerConsumerPressure(a, first, true, true);
    size_t       charge;
    const size_t allowance = controllerDatagramAllowance(a, first, &charge);
    controllerSend(a, first, 1, 'q', true);
    for (size_t i = 1; i < allowance; ++i)
        controllerSend(a, first, 1, 'z', true);
    controllerSend(a, first, 1, 'x', true);
    usercontroller_lstate_t *ls = usercontrollerGetLineState(a, first);
    require(lineIsAlive(first) && trafficshaperPending(&ls->directions[0].shaper) == allowance &&
                ls->budget.used.bytes == allowance && ls->budget.used.charge == allowance * charge,
            "datagram overflow did not preserve bounded accepted FIFO");
    require(controllerStats(auth).traffic.u == 4, "overflow datagram charged quota");
    usercontrollerTunnelOnQuiesceRequest(a, wwLifecycleProcessShutdown());
    usercontrollerTunnelOnWorkerQuiesce(a, 0, wwLifecycleProcessShutdown());
    require(! tunnelWakePending(&ls->directions[0].shaper.pacing), "quiescence retained asynchronous roots");
    controllerClose(a, first);
    authTestControllerDestroy(a);
    require(controllerStats(auth).traffic.u == 4, "Finish charged discarded accepted FIFO");

    controllerDatagramPressureCases(auth, advance);

    /* Streams close on overflow without charging either refused or queued
     * bytes. A quota-exhausting grant is forwarded exactly once. */
    controllerTraceReset();
    controllerPolicy(auth, 100, 0, 0);
    a     = authTestControllerCreate(auth);
    first = authTestControllerOpen(a);
    controllerConsumerPressure(a, first, true, true);
    require(lineTryRebindBudget(a->prev, first, true, NULL, 0), "close the WW data allowance");
    controllerSend(a, first, 1, 'o', true);
    require(! lineIsAlive(first) && first->aborting && controllerStats(auth).traffic.u == 0 &&
                ! lineInputCost(first, true).charge,
            "stream overflow leaked or charged input");
    twfReleaseObservedLine(first);
    authTestControllerDestroy(a);
    controllerPolicy(auth, 0, 0, 3);
    a     = authTestControllerCreate(auth);
    first = authTestControllerOpen(a);
    controllerSend(a, first, 5, 'f', true);
    require(delivered[0] == 5 && controllerStats(auth).traffic.u == 5 && ! lineIsAlive(first),
            "quota-ending chunk must be charged and forwarded once before close");
    twfReleaseObservedLine(first);
    authTestControllerDestroy(a);

    for (unsigned finish_in_payload = 0; finish_in_payload < 2; ++finish_in_payload)
    {
        controllerTraceReset();
        controllerPolicy(auth, 0, 0, 3);
        a                                                                   = authTestControllerCreate(auth);
        ((usercontroller_tstate_t *) tunnelGetState(a))->fixed_payload_mode = kUserControllerPayloadDatagram;
        a->next->fnFinishU                                                  = datagramBorrowerFinished;
        if (finish_in_payload)
            a->next->fnPayloadU = finishReceiverDuringPayload;
        first = authTestControllerOpen(a);
        controllerSend(a, first, 5, 'q', true);
        require(! lineIsAlive(first) && owner_finishes == 1 && datagram_borrower_finishes == ! finish_in_payload &&
                    frames == 1 && delivered[0] == 5 && controllerStats(auth).traffic.u == 5,
                "datagram quota close repeated Finish or lost its committed delivery");
        twfReleaseObservedLine(first);
        authTestControllerDestroy(a);
    }

    /* A consumer can close during Payload, including the final chunk.
     * The helper's physical reference must never grant access to dead state. */
    controllerTraceReset();
    controllerPolicy(auth, 100, 0, 0);
    advance(1000);
    a                = authTestControllerCreate(auth);
    first            = authTestControllerOpen(a);
    close_in_payload = true;
    controllerSend(a, first, 11, 'r', true);
    advance(0);
    require(! lineIsAlive(first) && delivered[0] == 10 && controllerStats(auth).traffic.u == 10,
            "Payload reentry charged or forwarded discarded suffix");
    twfReleaseObservedLine(first);
    authTestControllerDestroy(a);

    controllerTraceReset();
    controllerPolicy(auth, 0, 0, 3);
    a               = authTestControllerCreate(auth);
    a->prev->fnFinishD = recordFinish;
    a->next->fnFinishU = finished;
    first             = authTestControllerOpen(a);
    observed_finishes = 0;
    controllerSend(a, first, 5, 'v', false);
    require(! lineIsAlive(first) && first->aborting && observed_finishes == 0 && delivered[1] == 5 &&
                controllerStats(auth).traffic.d == 5 && controllerStats(auth).traffic.u == 0 && owner_finishes == 0,
            "downstream quota crossing must hand off once and abort without orderly Finish");
    twfReleaseObservedLine(first);
    authTestControllerDestroy(a);

    controllerTraceReset();
    controllerPolicy(auth, 100, 100, 0);
    advance(1000);
    a     = authTestControllerCreate(auth);
    first = authTestControllerOpen(a);
    controllerSend(a, first, 11, 'u', true);
    controllerSend(a, first, 11, 'd', false);
    ls = usercontrollerGetLineState(a, first);
    require(wloopDeferPending(&ls->directions[0].shaper.pacing.deferred) &&
                wloopDeferPending(&ls->directions[1].shaper.pacing.deferred),
            "both directions must track their admitted continuations");
    usercontrollerTunnelOnQuiesceRequest(a, wwLifecycleProcessShutdown());
    usercontrollerTunnelOnWorkerQuiesce(a, 0, wwLifecycleProcessShutdown());
    controllerClose(a, first);
    authTestControllerDestroy(a);
    advance(0); // Destruction must have removed both deferred callbacks.
    require(delivered[0] == 0 && delivered[1] == 0 && controllerStats(auth).traffic.u == 0,
            "quiescence delivered or charged discarded continuation work");

    for (unsigned hold = 0; hold < 2; ++hold)
    {
        controllerFinalDrain(auth, advance, false, hold);
        controllerFinalDrain(auth, advance, true, hold);
    }
    controllerFinishWithFullSharedBudget(auth);
    controllerInterruptedFinish(auth, advance, false);
    controllerInterruptedFinish(auth, advance, true);

    controllerContinuationRefused(auth);
    controllerDeferredStop(auth);
}

void authTestControllerMultiplierCases(tunnel_t *auth, void (*advance)(unsigned), uint32_t scale)
{
    controllerDeferredGrant(auth, advance, true, false);
    controllerTraceReset();
    controllerPolicy(auth, 10, 0, 0);
    tunnel_t *controller = authTestControllerCreate(auth);
    line_t   *line       = authTestControllerOpen(controller);
    controllerSend(controller, line, 3, 'm', true);
    require(controllerStats(auth).traffic.u == 0, "multiplier applied on queue admission");
    advance(0);
    require(delivered[0] == 1 && controllerStats(auth).traffic.u == scale / kUserTrafficMultiplierScale,
            "split delivery multiplier must apply once to raw bytes");
    controllerClose(controller, line);
    line = authTestControllerOpen(controller);
    controllerSend(controller, line, 1, 'n', true);
    advance(100);
    require(delivered[0] == 2 && controllerStats(auth).traffic.u == 2U * scale / kUserTrafficMultiplierScale,
            "discarded queued suffix changed multiplier carry or next handoff charge");
    controllerClose(controller, line);
    authTestControllerDestroy(controller);
}
