/*
 * Covers: normal transparent forwarding and permanent worker packet bypass.
 * Setup: A 256-tunnel chain with shuffled link order, real line pools, and two registered
 * workers bound in turn. The fixture owns normal lines and the chain owns both packet lines.
 * Checks: default/explicit/context dispatch across all 256 slots, consecutive boundary skips,
 * line isolation and reuse, creator and Init chain identity, Init/Est directions, repeated Est, Pause/Resume, Finish,
 * packet publication and the certified packet enqueue boundary. Normal relays clear state once and stay in the
 * route until Finish. Startup rollback can discard a raw companion. Isolated cases reject managed progress,
 * raw packet disposal, invalid chain teardown, unbalanced holds and a replacement creator, even after death.
 * Debug rejects dirty state. No network or concurrency claim. CTest: waterwall.tunnel_bypass_unit
 */
#include "wwapi.h"

#include "fixtures/packet_workers.h"
#include "net/tunnel_dispatch.h"
#include "net/tunnel_progress.h"
#include "wloop_internal.h"

#if defined(OS_LINUX)
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

// A later pool-balance failure must not mask releasing a line before
// the chain has checked every worker's slot.
static bool forbid_line_release;
void        __real_lineUnref(line_t *line);
void        __wrap_lineUnref(line_t *line);

void __wrap_lineUnref(line_t *line)
{
    if (forbid_line_release)
        _Exit(26);
    __real_lineUnref(line);
}
#endif

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

enum
{
    kInit,
    kEst,
    kFinish,
    kPause,
    kResume,
    kPayload
};

static tunnel_t *expected_tunnel;
static line_t   *expected_line;
static sbuf_t   *expected_payload;
static unsigned  expected_event;
static bool      expected_upstream;
static unsigned  deliveries;
static line_t   *transparent_line;
static unsigned  relay_cleanups;

static void record(tunnel_t *t, line_t *line, unsigned event, bool upstream)
{
    require(t == expected_tunnel, "dispatch reached the wrong tunnel");
    require(line == expected_line, "dispatch changed the line");
    require(event == expected_event && upstream == expected_upstream, "dispatch changed the event or direction");
    if (line == transparent_line && event == kPayload)
        require(line->lifetime_holds == kMaxChainLen - 1, "payload skipped a transparent forwarding frame");
    require(++deliveries == 1, "event was delivered more than once");
}

#define RECORD_EVENT(name, event, upstream)                                                                            \
    static void name(tunnel_t *t, line_t *line)                                                                        \
    {                                                                                                                  \
        record(t, line, event, upstream);                                                                              \
    }

RECORD_EVENT(recordInitU, kInit, true)
RECORD_EVENT(recordInitD, kInit, false)
RECORD_EVENT(recordEstU, kEst, true)
RECORD_EVENT(recordEstD, kEst, false)
RECORD_EVENT(recordFinishU, kFinish, true)
RECORD_EVENT(recordFinishD, kFinish, false)
RECORD_EVENT(recordPauseU, kPause, true)
RECORD_EVENT(recordPauseD, kPause, false)
RECORD_EVENT(recordResumeU, kResume, true)
RECORD_EVENT(recordResumeD, kResume, false)

static void recordPayload(tunnel_t *t, line_t *line, sbuf_t *buf, bool upstream)
{
    record(t, line, kPayload, upstream);
    require(buf == expected_payload && sbufGetLength(buf) == 1 && ((const uint8_t *) sbufGetRawPtr(buf))[0] == 0xA5,
            "dispatch changed the payload identity or contents");
    sbufDestroy(buf);
}

static input_result_t recordPayloadU(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    recordPayload(t, line, buf, true);
    return kInputReady;
}

static input_result_t recordPayloadD(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    recordPayload(t, line, buf, false);
    return kInputReady;
}

static void installRecorders(tunnel_t *t)
{
    t->onLineCleanup   = NULL;
    t->fnInitU         = recordInitU;
    t->fnInitD         = recordInitD;
    t->fnEstU          = recordEstU;
    t->fnEstD          = recordEstD;
    t->fnFinishU       = recordFinishU;
    t->fnFinishD       = recordFinishD;
    t->fnPacketPauseU  = recordPauseU;
    t->fnPacketPauseD  = recordPauseD;
    t->fnPacketResumeU = recordResumeU;
    t->fnPacketResumeD = recordResumeD;
    t->fnPayloadU      = recordPayloadU;
    t->fnPayloadD      = recordPayloadD;
}

static sbuf_t *makePayload(void)
{
    sbuf_t *buf = sbufCreate(1);
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = 0xA5;
    expected_payload          = buf;
    return buf;
}

static void requireAllEnabled(const line_t *line, tunnel_t *const *path, const char *message)
{
    require(line->slot_count == kMaxChainLen, "full chain did not reserve all 256 slots");
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        require(tunnelIsEnabledForLine(path[i], line), message);
}

static void requireOnlyCreator(line_t *line, tunnel_t **path, tunnel_t *owner)
{
    requireAllEnabled(line, path, "new line retained a disabled protocol");
    require(line->participant_count == 1, "new line did not count exactly one creator");
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        require(lineTunnelIsAttached(line, path[i]) == (path[i] == owner),
                "fresh line attached an unexpected participant or lost its creator");
}

/* Every slot can be the sole owner, including slots with no protocol state. */
static void testSingleParticipant(tunnel_t **path)
{
    for (unsigned i = 0; i < kMaxChainLen; ++i)
    {
        line_t *line = twfObservedLine(path[i]);
        requireOnlyCreator(line, path, path[i]);
        require(lineHasParticipants(line) && lineIsAlive(line), "sole creator did not keep its line alive");
        tunnelCloseFrom(path[i], line);
        require(! tunnelIsEnabledForLine(path[i], line), "retired creator became fresh");
        twfReleaseObservedLine(line);
    }
}

static void requireOnlyBypassed(const line_t *line, tunnel_t **tunnels, const bool *bypassed)
{
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        require(tunnelIsEnabledForLine(tunnels[i], line) == ! bypassed[i] && ! lineTunnelIsAttached(line, tunnels[i]),
                "packet bypass changed another slot or attached a normal participant");
}

static void testDispatch(line_t *line, tunnel_t **path, unsigned disabled)
{
    const struct
    {
        TunnelFlowRoutineInit direct[2];
        TunnelFlowRoutineInit neighbor[2];
        TunnelFlowRoutineInit defaults[2];
    } events[] = {
        {{tunnelDownstreamInit, tunnelUpstreamInit},
         {tunnelPrevDownstreamInit, tunnelNextUpstreamInit},
         {NULL, tunnelDefaultUpstreamInit}},
        {{tunnelDownstreamEst, tunnelUpstreamEst},
         {tunnelPrevDownstreamEst, tunnelNextUpstreamEst},
         {tunnelDefaultDownstreamEst, NULL}},
        {{tunnelDownstreamFinish, tunnelUpstreamFinish},
         {tunnelPrevDownstreamFinish, tunnelNextUpstreamFinish},
         {tunnelDefaultDownstreamFinish, tunnelDefaultUpstreamFinish}},
        {{tunnelPacketDownstreamPause, tunnelPacketUpstreamPause},
         {tunnelPacketPrevDownstreamPause, tunnelPacketNextUpstreamPause},
         {tunnelPacketDefaultDownstreamPause, tunnelPacketDefaultUpstreamPause}},
        {{tunnelPacketDownstreamResume, tunnelPacketUpstreamResume},
         {tunnelPacketPrevDownstreamResume, tunnelPacketNextUpstreamResume},
         {tunnelPacketDefaultDownstreamResume, tunnelPacketDefaultUpstreamResume}},
    };
    expected_line = line;
    for (unsigned up = 0; up < 2; ++up)
    {
        tunnel_t *sender  = path[up ? 0 : 3];
        tunnel_t *initial = path[up ? 1 : 2];
        expected_tunnel   = up ? path[disabled + 1] : path[disabled == 2 ? 0 : 2];
        expected_upstream = up != 0;
        for (unsigned event = 0; event <= kPayload; ++event)
        {
            expected_event = event;
            // Packet signals are directional helpers only. Contexts carry
            // Init, Est, Payload or Finish.
            const unsigned modes = event == kPause || event == kResume ? 3 : 4;
            for (unsigned mode = 0; mode < modes; ++mode)
            {
                deliveries = 0;
                if (event == kPayload)
                {
                    sbuf_t *buf = makePayload();
                    if (mode == 0)
                        (up ? tunnelUpstreamPayload : tunnelDownstreamPayload)(initial, line, buf);
                    else if (mode == 1)
                        (up ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload)(sender, line, buf);
                    else if (mode == 2)
                    {
                        sender->fnPayloadU = tunnelDefaultUpstreamPayload;
                        sender->fnPayloadD = tunnelDefaultDownstreamPayload;
                        (up ? tunnelUpstreamPayload : tunnelDownstreamPayload)(sender, line, buf);
                        installRecorders(sender);
                    }
                    else
                    {
                        context_t context = {.line = line, .payload = buf};
                        (up ? contextApplyOnTunnelU : contextApplyOnTunnelD)(&context, initial);
                        require(context.payload == NULL, "context retained transferred payload ownership");
                    }
                }
                else if (mode == 0)
                    events[event].direct[up](initial, line);
                else if (mode == 1)
                    events[event].neighbor[up](sender, line);
                else if (mode == 2)
                {
                    if (events[event].defaults[up] == NULL)
                        continue; // These two stream defaults intentionally reject the callback.
                    events[event].defaults[up](sender, line);
                }
                else
                {
                    context_t context = {
                        .line = line, .init = event == kInit, .est = event == kEst, .finish = event == kFinish};
                    (up ? contextApplyOnTunnelU : contextApplyOnTunnelD)(&context, initial);
                }
                require(deliveries == 1, "event was not delivered");
                twfRequirePacketHold(line);
            }
        }
    }
}

static void testPacketStartupRollback(void)
{
    tunnel_t *owner = tunnelCreate(NULL, 0, 0);
    require(owner != NULL, "missing rollback fixture");
    tunnel_chain_t *chain = twfChainCreateForWorkers(&owner, 1, true, 2);

    // The source still owns a refused cross-worker handoff, including the pair's extra reference.
    line_t *companion = lineCreateForWorker(0, chain, 1);
    lineRef(companion);
    lineReleaseUnregistered(companion);
    twfReleaseObservedLine(companion);

    // No worker has received Init. Teardown can outlive the worker registry.
    testWorkerUnbindWID();
    worker_t *registry = GSTATE.workers;
    GSTATE.workers     = NULL;
    twfChainDestroy(chain);
    GSTATE.workers = registry;
    testWorkerBindWID(0);
    tunnelDestroy(owner);
}

/* Each window shares a still-active endpoint with the next window.
 * Keep earlier bypasses in place on worker 0. Worker 1 must retain the
 * complete path even as worker 0 bypasses consecutive slots. */
static void testBoundaryDispatch(tunnel_chain_t *chain, tunnel_t **tunnels, tunnel_t **path)
{
    line_t *line                   = tunnelchainGetWorkerPacketLine(chain, 0);
    line_t *other                  = tunnelchainGetWorkerPacketLine(chain, 1);
    bool    bypassed[kMaxChainLen] = {false};
    require(line != other && tunnelchainIsWorkerPacketLine(chain, line) && tunnelchainIsWorkerPacketLine(chain, other),
            "chain omitted an independent worker packet line");
    requireAllEnabled(line, tunnels, "new line did not enable every tunnel");
    for (unsigned window = 0; window < 12; window += 3)
    {
        testDispatch(line, &path[window], 0);
        for (unsigned disabled = 1; disabled <= 2; ++disabled)
        {
            tunnel_t *t = path[window + disabled];
            tunnelBypassLine(t, line);
            tunnelBypassLine(t, line);
            bypassed[t->chain_index] = true;
            requireOnlyBypassed(line, tunnels, bypassed);
            testDispatch(line, &path[window], disabled);
            testWorkerBindWID(1);
            requireAllEnabled(other, tunnels, "bypass affected another worker");
            testDispatch(other, &path[window], 0);
            testWorkerBindWID(0);
            requireOnlyBypassed(line, tunnels, bypassed);
        }
    }
}

static tunnel_t **forwarding_path;
static unsigned   forwarding_visits;

static bool visitForwardingTunnel(tunnel_t *t, line_t *line, unsigned event, bool upstream)
{
    require(line == expected_line && event == expected_event && upstream == expected_upstream,
            "full active path changed line, event or direction");
    require(forwarding_visits < kMaxChainLen, "full active path delivered too many callbacks");
    unsigned position = upstream ? forwarding_visits : kMaxChainLen - 1 - forwarding_visits;
    require(t == forwarding_path[position], "full active path skipped or reordered an enabled tunnel");
    require(tunnelIsEnabledForLine(t, line), "full active path reached a disabled tunnel");
    return ++forwarding_visits == kMaxChainLen;
}

#define FORWARD_EVENT(name, event, upstream, next)                                                                     \
    static void name(tunnel_t *t, line_t *line)                                                                        \
    {                                                                                                                  \
        if (visitForwardingTunnel(t, line, event, upstream))                                                           \
        {                                                                                                              \
            record(t, line, event, upstream);                                                                          \
            return;                                                                                                    \
        }                                                                                                              \
        next(t, line);                                                                                                 \
    }

FORWARD_EVENT(forwardInitU, kInit, true, tunnelNextUpstreamInit)
FORWARD_EVENT(forwardInitD, kInit, false, tunnelPrevDownstreamInit)
FORWARD_EVENT(forwardEstU, kEst, true, tunnelNextUpstreamEst)
FORWARD_EVENT(forwardEstD, kEst, false, tunnelPrevDownstreamEst)
FORWARD_EVENT(forwardFinishU, kFinish, true, tunnelNextUpstreamFinish)
FORWARD_EVENT(forwardFinishD, kFinish, false, tunnelPrevDownstreamFinish)
FORWARD_EVENT(forwardPauseU, kPause, true, tunnelPacketNextUpstreamPause)
FORWARD_EVENT(forwardPauseD, kPause, false, tunnelPacketPrevDownstreamPause)
FORWARD_EVENT(forwardResumeU, kResume, true, tunnelPacketNextUpstreamResume)
FORWARD_EVENT(forwardResumeD, kResume, false, tunnelPacketPrevDownstreamResume)

static void forwardPayload(tunnel_t *t, line_t *line, sbuf_t *buf, bool upstream)
{
    if (visitForwardingTunnel(t, line, kPayload, upstream))
    {
        recordPayload(t, line, buf, upstream);
        return;
    }
    (upstream ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload)(t, line, buf);
}

static input_result_t forwardPayloadU(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    forwardPayload(t, line, buf, true);
    return kInputReady;
}

static input_result_t forwardPayloadD(tunnel_t *t, line_t *line, input_t *input)
{
    sbuf_t *buf = inputTake(input);
    forwardPayload(t, line, buf, false);
    return kInputReady;
}

static void testFullActivePath(tunnel_chain_t *chain, tunnel_t **path)
{
    forwarding_path = path;
    for (unsigned i = 0; i < kMaxChainLen; ++i)
    {
        path[i]->fnInitU         = forwardInitU;
        path[i]->fnInitD         = forwardInitD;
        path[i]->fnEstU          = forwardEstU;
        path[i]->fnEstD          = forwardEstD;
        path[i]->fnFinishU       = forwardFinishU;
        path[i]->fnFinishD       = forwardFinishD;
        path[i]->fnPacketPauseU  = forwardPauseU;
        path[i]->fnPacketPauseD  = forwardPauseD;
        path[i]->fnPacketResumeU = forwardResumeU;
        path[i]->fnPacketResumeD = forwardResumeD;
        path[i]->fnPayloadU      = forwardPayloadU;
        path[i]->fnPayloadD      = forwardPayloadD;
    }
    const TunnelFlowRoutineInit events[][2] = {
        {tunnelDownstreamInit, tunnelUpstreamInit},
        {tunnelDownstreamEst, tunnelUpstreamEst},
        {tunnelDownstreamFinish, tunnelUpstreamFinish},
        {tunnelPacketDownstreamPause, tunnelPacketUpstreamPause},
        {tunnelPacketDownstreamResume, tunnelPacketUpstreamResume},
    };
    line_t *line = tunnelchainGetWorkerPacketLine(chain, 0);
    for (unsigned up = 0; up < 2; ++up)
    {
        for (unsigned event = 0; event <= kPayload; ++event)
        {
            expected_line     = line;
            expected_tunnel   = path[up ? kMaxChainLen - 1 : 0];
            expected_event    = event;
            expected_upstream = up != 0;
            forwarding_visits = deliveries = 0;
            if (event == kPayload)
                (up ? tunnelUpstreamPayload
                    : tunnelDownstreamPayload)(path[up ? 0 : kMaxChainLen - 1], line, makePayload());
            else
                events[event][up](path[up ? 0 : kMaxChainLen - 1], line);
            require(forwarding_visits == kMaxChainLen && deliveries == 1,
                    "full active path did not visit all 256 tunnels");
            twfRequirePacketHold(line);
            requireAllEnabled(line, path, "full active path disabled a tunnel");
            require(atomicLoadU32Relaxed(&line->allocation_refs) == 1, "full packet traversal leaked a reference");
        }
    }
    /* The creator is already attached. Drive all 255 receivers through
     * Init and verify all slots retire on the return traversal. */
    line_t *flow = twfObservedLine(path[0]);
    requireOnlyCreator(flow, path, path[0]);
    expected_line     = flow;
    expected_tunnel   = path[kMaxChainLen - 1];
    expected_event    = kInit;
    expected_upstream = true;
    forwarding_visits = 1;
    deliveries        = 0;
    tunnelNextUpstreamInit(path[0], flow);
    require(flow->participant_count == kMaxChainLen && lineIsAlive(flow) && flow->lifetime_holds == 0,
            "a full chain lost its participants after Init returned");
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        require(lineTunnelIsAttached(flow, path[i]) && tunnelIsEnabledForLine(path[i], flow),
                "Init failed to activate a normal participant");

    // The highest slot is near the start of this shuffled route. Its held
    // upload must not hide a reverse Finish or survive that slot's retirement.
    require(path[1]->chain_index == kMaxChainLen - 1, "fixture did not exercise the last runtime slot");
    tunnelHoldUpstreamInput(path[1], flow);
    tunnelNextUpstreamPayload(path[0], flow, makePayload());
    require(tunnelReceiverPayloadPending(path[1], flow, true) && ! tunnelReceiverPayloadPending(path[1], flow, false) &&
                ! tunnelDispatchHasRunnableEntries(flow),
            "last slot did not hold just its upstream payload");

    expected_tunnel   = path[0];
    expected_event    = kFinish;
    expected_upstream = false;
    forwarding_visits = 1;
    deliveries        = 0;
    tunnelCloseFrom(path[kMaxChainLen - 1], flow);
    require(! lineIsAlive(flow) && forwarding_visits == kMaxChainLen && deliveries == 1,
            "full normal close did not retire the chain");
    require(! tunnelPayloadPending(flow, true), "last slot retained its blocked upload after Finish");
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        require(! lineTunnelIsAttached(flow, path[i]) && ! tunnelIsEnabledForLine(path[i], flow),
                "Finish left a live or fresh slot");
    twfReleaseObservedLine(flow);
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        installRecorders(path[i]);
}

static void establishDuringInit(tunnel_t *t, line_t *line)
{
    tunnelPrevDownstreamEst(t, line);
}

static void acceptInit(tunnel_t *t, line_t *line)
{
    require(lineTunnelIsAttached(line, t), "tail did not attach on Init");
}

static void testRepeatedEst(tunnel_chain_t *chain, tunnel_t **path)
{
    line_t *line      = tunnelchainGetWorkerPacketLine(chain, getCurrentWorkerWID());
    path[0]->fnEstD   = recordEstD;
    path[1]->fnEstD   = tunnelDefaultDownstreamEst;
    expected_tunnel   = path[0];
    expected_line     = line;
    expected_event    = kEst;
    expected_upstream = false;

    for (unsigned notification = 0; notification < 3; ++notification)
    {
        if (notification == 2)
            tunnelBypassLine(path[1], line);
        deliveries = 0;
        tunnelPrevDownstreamEst(path[2], line);
        require(deliveries == 1, "repeated Est did not reach the listener exactly once");
    }

    installRecorders(path[0]);
    installRecorders(path[1]);
}

static void checkAdvisoryPauseResume(line_t *line, tunnel_t *owner, tunnel_t *tail)
{
    // Resume need not follow Pause, repeats reach the receiver, and Pause is no payload gate.
    const unsigned events[] = {kResume, kResume, kPause, kPause, kPayload, kResume, kResume, kPayload};
    expected_line           = line;
    for (unsigned up = 0; up < 2; ++up)
    {
        for (unsigned i = 0; i < ARRAY_SIZE(events); ++i)
        {
            expected_event = events[i];
            // Pressure runs opposite to the payload it asks the source to stop producing.
            expected_upstream = events[i] == kPayload ? up == 0 : up != 0;
            expected_tunnel   = expected_upstream ? tail : owner;
            tunnel_t *sender  = expected_upstream ? owner : tail;
            deliveries        = 0;
            if (events[i] == kPayload)
                (expected_upstream ? tunnelNextUpstreamPayload
                                   : tunnelPrevDownstreamPayload)(sender, line, makePayload());
            else if (events[i] == kPause)
                (up ? tunnelPacketNextUpstreamPause : tunnelPacketPrevDownstreamPause)(sender, line);
            else
                (up ? tunnelPacketNextUpstreamResume : tunnelPacketPrevDownstreamResume)(sender, line);
            require(deliveries == 1, "transparent defaults lost an advisory signal or payload");
        }
    }
}

static void checkTransparentData(line_t *line, tunnel_t *owner, tunnel_t *tail)
{
    expected_line  = line;
    expected_event = kPayload;
    for (unsigned up = 0; up < 2; ++up)
    {
        expected_upstream = up != 0;
        expected_tunnel   = up ? tail : owner;
        deliveries        = 0;
        (up ? tunnelNextUpstreamPayload : tunnelPrevDownstreamPayload)(up ? owner : tail, line, makePayload());
        require(deliveries == 1, "transparent defaults lost a payload");
    }
}

static void testAdvisoryPauseResume(tunnel_chain_t *chain, tunnel_t **path)
{
    line_t *line = tunnelchainGetWorkerPacketLine(chain, getCurrentWorkerWID());
    for (unsigned i = 1; i <= 2; ++i)
    {
        path[i]->fnPacketPauseU  = tunnelPacketDefaultUpstreamPause;
        path[i]->fnPacketPauseD  = tunnelPacketDefaultDownstreamPause;
        path[i]->fnPacketResumeU = tunnelPacketDefaultUpstreamResume;
        path[i]->fnPacketResumeD = tunnelPacketDefaultDownstreamResume;
        path[i]->fnPayloadU      = tunnelDefaultUpstreamPayload;
        path[i]->fnPayloadD      = tunnelDefaultDownstreamPayload;
    }

    checkAdvisoryPauseResume(line, path[0], path[3]);
    requireAllEnabled(line, path, "transparent notification forwarding bypassed an active tunnel");
    installRecorders(path[1]);
    installRecorders(path[2]);
}

static void releaseRelay(tunnel_t *t, line_t *line, line_cleanup_reason_t reason)
{
    require(reason == kLineCleanupNormal, "relay unexpectedly aborted");
    if (line != transparent_line)
        return; // On the companion, relayInit claimed no resources.
    require(line == transparent_line && lineTunnelIsAttached(line, t) && tunnelIsEnabledForLine(t, line) &&
                ! lineCanStartWork(line, t),
            "cleanup ran after retirement or with protocol admission open");
    uint8_t *state = lineGetState(line, t);
    if (t->lstate_size != 0)
    {
        require(state[0] == 0xA5 && state[t->lstate_size - 1] == 0xA5, "relay state was cleared before cleanup");
        lineZeroState(state, t->lstate_size);
    }
    ++relay_cleanups;
}

static void relayInit(tunnel_t *t, line_t *line)
{
    require(lineCanStartWork(line, t), "relay was not active at Init entry");
    if (line != transparent_line)
        return; // On the companion line this same instance remains an active endpoint.
    if (t->lstate_size != 0)
        memorySet(lineGetState(line, t), 0xA5, t->lstate_size);
    tunnelNextUpstreamInit(t, line);
    tunnelMakeTransparent(t, line);
}

static void testTransparentRoute(tunnel_t **path)
{
    tunnel_t *owner = path[0];
    tunnel_t *tail  = path[kMaxChainLen - 1];
    for (unsigned i = 1; i + 1 < kMaxChainLen; ++i)
    {
        path[i]->onLineCleanup = releaseRelay;
        path[i]->fnInitU       = relayInit;
    }
    tail->fnInitU = establishDuringInit;
    owner->fnEstD = recordEstD;

    line_t *other = lineCreateForTunnel(owner, 0);
    lineRef(other);
    tunnelNextUpstreamInit(owner, other);

    uintptr_t previous = 0;
    for (unsigned up = 0; up < 2; ++up)
    {
        line_t *line = lineCreateForTunnel(owner, 0);
#if BYPASS_GENERIC_POOL != 1
        require(up == 0 || (uintptr_t) line == previous, "normal line was not reused from the pool");
#endif
        previous = (uintptr_t) line;
        lineRef(line);
        requireOnlyCreator(line, path, owner);
        transparent_line  = line;
        expected_line     = line;
        expected_tunnel   = owner;
        expected_event    = kEst;
        expected_upstream = false;
        relay_cleanups = deliveries = 0;
        tunnelNextUpstreamInit(owner, line);
        require(deliveries == 1, "Est queued before transition missed the owner");
        require(relay_cleanups == kMaxChainLen - 2, "wrong relay cleanup count during Init");
        require(line->participant_count == kMaxChainLen, "transparency retired a participant");
        // A companion of this route must not inherit its attachments or disabled protocols.
        line_t *companion = twfObservedLine(tail);
        requireOnlyCreator(companion, path, tail);
        lineCopyContext(companion, line);
        requireOnlyCreator(companion, path, tail);
        tunnelCloseFrom(tail, companion);
        twfReleaseObservedLine(companion);
        for (unsigned i = 1; i + 1 < kMaxChainLen; ++i)
        {
            tunnel_t *relay = path[i];
            require(tunnelIsTransparentForLine(relay, line) && lineTunnelIsAttached(line, relay) &&
                        ! lineCanStartWork(line, relay),
                    "transparent slot lost its forwarding duty or admitted protocol work");
            const uint8_t *state = lineGetState(line, relay);
            for (unsigned j = 0; j < relay->lstate_size; ++j)
                require(state[j] == 0, "transition retained protocol state or padding");
        }
        for (unsigned i = 0; i < 2; ++i)
        {
            deliveries = 0;
            tunnelPrevDownstreamEst(tail, line);
            require(deliveries == 1, "transparent relay lost a repeated Est");
        }
        checkTransparentData(line, owner, tail);
        require(lineRunnableEventCount(line) == 0 && line->lifetime_holds == 0, "line failed to go idle");

        expected_line     = other;
        expected_tunnel   = path[1];
        expected_event    = kPayload;
        expected_upstream = true;
        deliveries        = 0;
        tunnelNextUpstreamPayload(owner, other, makePayload());
        require(deliveries == 1 && lineCanStartWork(other, path[1]), "transparency changed another line");
        checkTransparentData(line, owner, tail);

        expected_tunnel   = up ? tail : owner;
        expected_event    = kFinish;
        expected_upstream = up != 0;
        deliveries        = 0;
        tunnelCloseFrom(up ? owner : tail, line);
        require(deliveries == 1 && relay_cleanups == kMaxChainLen - 2, "Finish lost a hop or repeated cleanup");
        for (unsigned i = 0; i < kMaxChainLen; ++i)
            require(! lineTunnelIsAttached(line, path[i]) && ! tunnelIsEnabledForLine(path[i], line),
                    "Finish left an attachment or restored a protocol");
        transparent_line = NULL;
        twfReleaseObservedLine(line);
    }
    discard previous;

    expected_line     = other;
    expected_tunnel   = path[1];
    expected_event    = kFinish;
    expected_upstream = true;
    deliveries        = 0;
    tunnelCloseFrom(owner, other);
    require(deliveries == 1, "active companion lost its protocol Finish");
    twfReleaseObservedLine(other);
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        installRecorders(path[i]);
}

static void testTransitionRequiresDestroyedState(tunnel_chain_t *chain, tunnel_t *t, bool packet)
{
    line_t *line =
        packet ? tunnelchainGetWorkerPacketLine(chain, getCurrentWorkerWID()) : lineCreateForTunnel(t->prev, 0);
    if (! packet)
    {
        t->fnInitU = acceptInit;
        tunnelNextUpstreamInit(t->prev, line);
    }
    uint8_t *state = lineGetState(line, t);
    require(t->lstate_offset != 0 && t->lstate_size == 64, "fixture must exercise an offset and aligned padding");

#if defined(OS_LINUX) && defined(DEBUG)
    const uint32_t dirty_bytes[] = {0, t->lstate_size - 1};
    for (size_t i = 0; i < ARRAY_SIZE(dirty_bytes); ++i)
    {
        state[dirty_bytes[i]] = 0xA5;
        pid_t child           = fork();
        require(child >= 0, "failed to fork dirty line-state case");
        if (child == 0)
        {
            const struct rlimit no_core = {0, 0};
            require(setrlimit(RLIMIT_CORE, &no_core) == 0, "failed to disable core dumps for expected assertion");
            if (packet)
                tunnelBypassLine(t, line);
            else
                tunnelMakeTransparent(t, line);
            _Exit(0);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT,
                "transition accepted nonzero line state or padding");
        state[dirty_bytes[i]] = 0;
    }
#endif

    // This fixture's line state contains only inline bytes, so its destruction is zeroing the full slot.
    memorySet(state, 0xA5, t->lstate_size);
    memoryZeroAligned32(state, t->lstate_size);
    if (packet)
    {
        tunnelBypassLine(t, line);
        require(! tunnelIsEnabledForLine(t, line), "destroyed packet state could not be bypassed");
    }
    else
    {
        lineRef(line);
        tunnelMakeTransparent(t, line);
        require(tunnelIsTransparentForLine(t, line), "clean slot could not become transparent");
        require(! tunnelNeighborIsAttached(t->next, line, false) && ! tunnelCanSend(t, line, true),
                "transparency installed an edge to a fresh successor");
        tunnelCloseFrom(t->prev, line);
        twfReleaseObservedLine(line);
        installRecorders(t);
    }
}

static void testPacketDispatch(tunnel_chain_t *chain, tunnel_t **path)
{
    line_t *packet    = tunnelchainGetWorkerPacketLine(chain, 0);
    node_t  sink_node = {
         .type = (char *) "TestSink", .layer_group = kNodeLayer3, .flags = kNodeFlagPacketPayloadEnqueueOnly};
    node_t *original_node = path[2]->node;
    path[2]->node         = &sink_node;
    require(packettunnelCanEnqueueDownstreamInline(path[3], packet), "active certified sink was not eligible");
    tunnelBypassLine(path[2], packet);
    tunnelBypassLine(path[1], packet);
    require(! packettunnelCanEnqueueDownstreamInline(path[3], packet), "bypassed sink retained inline certification");
    path[2]->node = original_node;

    for (unsigned up = 0; up < 2; ++up)
    {
        tunnel_t *anchor = path[up ? 0 : 3];
        require(packettunnelConfigureLifecycleAnchor(anchor,
                                                     "test",
                                                     recordPayloadU,
                                                     up ? kPacketLifecycleAnchorPublishUpstream
                                                        : kPacketLifecycleAnchorPublishDownstream),
                "failed to configure packet publication");
        require(packettunnelLifecycleAnchorBind(anchor), "failed to bind packet publication");
        expected_tunnel   = path[up ? 3 : 0];
        expected_line     = packet;
        expected_event    = kPayload;
        expected_upstream = up != 0;
        deliveries        = 0;
        packettunnelLifecycleAnchorPublish(anchor, packet, makePayload());
        require(deliveries == 1 && lineIsAlive(packet), "packet publication failed or destroyed the packet line");
        installRecorders(anchor);
    }
}

static line_t *finishing_line;
static line_t *companion_line;

static void establishCompanion(tunnel_t *t, line_t *line)
{
    if (line == finishing_line)
    {
        tunnelPrevDownstreamEst(t, companion_line);
        require(deliveries == 0 && lineRunnableEventCount(companion_line) == 1,
                "a companion interrupted received Finish");
    }
}

static void closeAfterCompanionFinish(tunnel_t *t, line_t *line)
{
    record(t, line, kEst, false);
    /* The observer holds the allocation. Its former slot already retired. */
    require(! lineIsAlive(finishing_line), "a companion ran before the original Finish settled");
    tunnelCloseFrom(t, finishing_line);
    tunnelCloseFrom(t, finishing_line);
    require(! lineTunnelIsAttached(finishing_line, t), "a late close reopened the retired slot");
}

/* A -> B -> C on line 1. As B forwards Finish to C, C sends Est to B
 * on line 2. B on line 1 remains responsible for its own retirement. */
static void testFinishQueuesCompanion(tunnel_t **path, line_t *line)
{
    finishing_line = line;
    companion_line = lineCreateForTunnel(path[1], 0);
    lineRef(line);
    lineRef(companion_line);
    path[1]->fnInitU   = tunnelNextUpstreamInit;
    path[1]->fnFinishU = tunnelDefaultUpstreamFinish;
    path[1]->fnEstD    = closeAfterCompanionFinish;
    path[2]->fnInitU   = acceptInit;
    path[2]->fnFinishU = establishCompanion;
    tunnelNextUpstreamInit(path[1], companion_line);
    tunnelNextUpstreamInit(path[0], line);
    expected_tunnel   = path[1];
    expected_line     = companion_line;
    expected_event    = kEst;
    expected_upstream = false;
    deliveries        = 0;
    tunnelCloseFrom(path[0], line);
    require(deliveries == 1 && lineCanStartWork(companion_line, path[1]), "queued Est disturbed its own line");
    finishing_line = NULL;
    twfReleaseObservedLine(line);
    tunnelCloseFrom(path[1], companion_line);
    twfReleaseObservedLine(companion_line);
    companion_line = NULL;
    installRecorders(path[1]);
    installRecorders(path[2]);
}

#if defined(OS_LINUX)
static void unexpectedDelivery(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    _Exit(23);
}

static void attemptManagedDisposal(tunnel_t *owner, line_t *line)
{
    tunnelCloseFrom(owner, line);
    // One temporary hold and no participants look like a raw allocation.
    // The creator still identifies this as a managed lifetime.
    if (line->creator != owner || lineHasParticipants(line) || line->lifetime_holds != 1)
        _Exit(25);
    lineReleaseUnregistered(line);
    _Exit(24);
}

static void loseTemporaryHold(tunnel_t *owner, line_t *line)
{
    if (line->lifetime_holds != 1 || ! lineTunnelIsAttached(line, owner))
        _Exit(25);
    // The creator is still attached, so a life check alone would miss this.
    --line->lifetime_holds;
}

static void testTemporaryHoldGuards(tunnel_t *owner, line_t *line)
{
    require(lineCanStartWork(line, owner) && ! lineRunnableEventCount(line) && line->lifetime_holds == 0,
            "hold tests need an eligible inline delivery");
    const struct
    {
        uint16_t             holds;
        TunnelFlowRoutineEst callback;
        const char          *failure;
    } cases[] = {
        {0, attemptManagedDisposal, "raw disposal consumed the last managed frame"},
        {0, loseTemporaryHold, "dispatch exit accepted a missing temporary hold"},
        {UINT16_MAX, unexpectedDelivery, "hold overflow was not rejected before callback entry"},
    };
    for (unsigned i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        pid_t child = fork();
        require(child >= 0, "could not fork temporary hold test");
        if (child == 0)
        {
            owner->fnEstD        = cases[i].callback;
            line->lifetime_holds = cases[i].holds;
            tunnelDownstreamEst(owner, line);
            _Exit(24);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1, cases[i].failure);
    }
}

static void requireCreatorRejected(line_t *line, tunnel_t *unused, const char *message)
{
    require(unused->chain_index < line->slot_count && lineSlotPhase(line, unused) == kLineSlotFresh,
            "candidate creator must target a fresh slot");
    pid_t child = fork();
    require(child >= 0, "could not fork creator registration test");
    if (child == 0)
    {
        const struct rlimit no_core = {0, 0};
        discard             setrlimit(RLIMIT_CORE, &no_core);
        lineRegisterCreator(line, unused);
        _Exit(24);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1, message);
}

static void closeOnEst(tunnel_t *owner, line_t *line)
{
    tunnelCloseFrom(owner, line);
}

static void testSelectedCreatorRetirement(void)
{
    tunnel_t *owner = tunnelCreate(NULL, 0, 0), *unused = tunnelCreate(NULL, 0, 0), *chosen = tunnelCreate(NULL, 0, 0);
    require(owner && unused && chosen, "missing branch fixture");
    tunnelBind(owner, unused);
    tunnelBindDown(owner, chosen);
    owner->fnEstD         = closeOnEst;
    chosen->fnInitU       = acceptInit;
    chosen->fnFinishU     = recordFinishU;
    tunnel_chain_t *chain = twfChainCreate((tunnel_t *[]) {owner, unused, chosen}, 3, false);
    line_t         *line  = twfObservedLine(owner);
    tunnelSelectUpstreamInit(owner, line, chosen);

    // Neither end of the selected path is a middle relay.
    tunnel_t *ends[] = {owner, chosen};
    for (unsigned i = 0; i < ARRAY_SIZE(ends); ++i)
    {
        pid_t child = fork();
        require(child >= 0, "could not fork endpoint transparency test");
        if (child == 0)
        {
            tunnelMakeTransparent(ends[i], line);
            _Exit(24);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
                "an endpoint became transparent");
    }

    // Keep the reverse Finish queued until the owner has returned from Est.
    wloopEnterOperation();
    tunnelPrevDownstreamEst(chosen, line);
    require(lineIsAlive(line) && line->creator == owner && line->lifetime_holds == 0 &&
                tunnelNeighborIsAttached(owner, line, true) && ! lineTunnelIsAttached(line, owner) &&
                ! tunnelIsEnabledForLine(owner, line) && lineCanStartWork(line, chosen) &&
                lineRunnableEventCount(line) == 1 && atomicLoadU32Relaxed(&line->allocation_refs) == 4 &&
                lineHasCloseDeadline(line),
            "creator retirement lost the surviving branch or released the route early");
    requireCreatorRejected(line, unused, "a live line replaced its retired creator");
    expected_line     = line;
    expected_tunnel   = chosen;
    expected_event    = kFinish;
    expected_upstream = true;
    deliveries        = 0;
    wloopLeaveOperation(getCurrentWorker()->loop);
    require(deliveries == 1 && ! lineIsAlive(line) && line->creator == owner && ! lineTunnelIsAttached(line, chosen) &&
                ! tunnelIsEnabledForLine(chosen, line),
            "last branch Finish lost the creator identity or left the selected receiver attached");
    requireCreatorRejected(line, unused, "a dead line registered a new creator");
    twfReleaseObservedLine(line);
    // No remembered creator exists to reject registration after raw disposal.
    line_t *raw = lineCreate(chain, 0);
    lineRef(raw);
    lineReleaseUnregistered(raw);
    requireCreatorRejected(raw, unused, "creator registration revived a disposed allocation");
    twfReleaseObservedLine(raw);
    twfChainDestroy(chain);
    tunnelDestroy(chosen);
    tunnelDestroy(unused);
    tunnelDestroy(owner);
}

static void attemptDownstreamInit(tunnel_t *t, line_t *line)
{
    tunnelPrevDownstreamInit(t, line);
    _Exit(24); // Even a deferred attempt must fail before returning to the sender.
}

static void attemptUpstreamEst(tunnel_t *t, line_t *line)
{
    tunnelNextUpstreamEst(t, line);
    _Exit(24);
}

static void attemptForeignClose(tunnel_t *t, line_t *line)
{
    tunnelCloseFrom(t->prev, line);
    _Exit(24);
}

static void attemptForeignTransparency(tunnel_t *t, line_t *line)
{
    tunnelNextUpstreamInit(t, line);
    tunnelMakeTransparent(t->next, line);
    _Exit(24);
}

static void attemptNormalBypass(tunnel_t *t, line_t *line)
{
    tunnelBypassLine(t, line);
    _Exit(24);
}

static void attemptCloseDuringFinish(tunnel_t *t, line_t *line)
{
    tunnelCloseFrom(t, line);
    _Exit(24);
}

static void testRetirementOwnership(tunnel_t **path, line_t *line)
{
    const struct
    {
        TunnelFlowRoutineInit   init;
        TunnelFlowRoutineFinish finish;
        const char             *failure;
    } cases[] = {
        {attemptForeignClose, unexpectedDelivery, "a callback closed its caller's slot"},
        {attemptForeignTransparency, unexpectedDelivery, "a callback made another tunnel transparent"},
        {attemptNormalBypass, unexpectedDelivery, "a callback physically bypassed a normal relay"},
        {acceptInit, attemptCloseDuringFinish, "a receiver originated a second Finish"},
    };
    for (unsigned i = 0; i < ARRAY_SIZE(cases); ++i)
    {
        pid_t child = fork();
        require(child >= 0, "could not fork participant ownership test");
        if (child == 0)
        {
            path[1]->fnInitU   = cases[i].init;
            path[1]->fnFinishU = cases[i].finish;
            path[2]->fnInitU   = acceptInit;
            tunnelNextUpstreamInit(path[0], line);
            tunnelCloseFrom(path[0], line);
            _Exit(25);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1, cases[i].failure);
    }
}

#ifdef DEBUG
static void (*afterDefer)(tunnel_t *, line_t *);

static void attemptSecondDefer(tunnel_t *t, line_t *line)
{
    tunnelDeferFinish(t, line);
    if (afterDefer)
        afterDefer(t, line);
    tunnelDeferFinish(t, line);
    _Exit(24);
}

static void testFinishDeferralGuards(tunnel_t **path, line_t *line)
{
    // Completion changes the phase and Abort hides the public Deferred
    // query. Neither permits the handler to defer a second time.
    void (*const actions[])(tunnel_t *, line_t *) = {NULL, tunnelCompleteFinish, tunnelFailLine};
    for (unsigned i = 0; i < ARRAY_SIZE(actions); ++i)
    {
        pid_t child = fork();
        require(child >= 0, "could not fork repeated Finish deferral test");
        if (child == 0)
        {
            const struct rlimit no_core = {0, 0};
            discard             setrlimit(RLIMIT_CORE, &no_core);
            afterDefer         = actions[i];
            path[1]->fnInitU   = acceptInit;
            path[1]->fnFinishU = attemptSecondDefer;
            tunnelNextUpstreamInit(path[0], line);
            tunnelCloseFrom(path[0], line);
            _Exit(25);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT,
                "a normal Finish handler could defer twice");
    }
}
#endif

static void countCallback(void *context)
{
    ++*(unsigned *) context;
}

/* Neither registration, independent entry nor Init may use a different chain's slots,
 * even when both pairs have identical indices and reciprocal edges. */
static void testRejectsForeignChain(void)
{
    tunnel_t       *pairs[2][2];
    tunnel_chain_t *chains[2];
    for (unsigned i = 0; i < ARRAY_SIZE(pairs); ++i)
    {
        pairs[i][0] = tunnelCreate(NULL, 0, 0);
        pairs[i][1] = tunnelCreate(NULL, 0, 0);
        require(pairs[i][0] != NULL && pairs[i][1] != NULL, "failed to create reciprocal pair");
        tunnelBind(pairs[i][0], pairs[i][1]);
        pairs[i][1]->fnInitU = unexpectedDelivery;
        chains[i]            = twfChainCreate(pairs[i], ARRAY_SIZE(pairs[i]), false);
    }
    require(pairs[0][0]->chain_index == pairs[1][0]->chain_index &&
                pairs[0][1]->chain_index == pairs[1][1]->chain_index,
            "test requires colliding indices");

    line_t *raw = lineCreate(chains[0], 0);
    requireCreatorRejected(raw, pairs[1][0], "raw line accepted another chain's creator");
    tunnel_t unindexed = {.chain = chains[0]};
    requireCreatorRejected(raw, &unindexed, "raw line accepted a tunnel absent from its chain's index");
    lineReleaseUnregistered(raw);

    line_t *line  = twfObservedLine(pairs[0][0]);
    tunnel_drain_t drain   = {0};
    unsigned       calls   = 0;
    tunnel_t      *wrong[] = {pairs[1][0], &unindexed};
    for (unsigned i = 0; i < ARRAY_SIZE(wrong); ++i)
    {
        require(! tunnelRetainDrain(wrong[i], line, &drain) && ! drain.line,
                "an unrelated owner retained the creator's drain");
        require(! lineCanStartWork(line, wrong[i]) && ! tunnelDispatchAdmitCallback(line, wrong[i]) &&
                    ! tunnelRunRoot(wrong[i], line, countCallback, &calls),
                "a matching index admitted the wrong callback owner");
    }
    require(tunnelRetainDrain(pairs[0][0], line, &drain) && tunnelRunDrain(&drain, countCallback, &calls) && calls == 1,
            "rejected callbacks interfered with the creator's drain");
    pid_t   child = fork();
    require(child >= 0, "could not fork mismatched Init test");
    if (child == 0)
    {
        tunnelUpstreamInit(pairs[1][1], line);
        _Exit(24);
    }
    int status;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
            "normal Init admitted another chain's reciprocal edge");
    tunnelCloseFrom(pairs[0][0], line);
    twfReleaseObservedLine(line);
    for (unsigned i = 0; i < ARRAY_SIZE(pairs); ++i)
    {
        twfChainDestroy(chains[i]);
        tunnelDestroy(pairs[i][1]);
        tunnelDestroy(pairs[i][0]);
    }
}

static void testNormalDirections(tunnel_t **path, line_t *line)
{
    // Reject packet controls before delivery, even on a dual-role tunnel
    // and even when the target has a corresponding packet handler.
    void (*const packet_events[])(tunnel_t *, line_t *) = {tunnelPacketUpstreamPause,
                                                           tunnelPacketUpstreamResume,
                                                           tunnelPacketDownstreamPause,
                                                           tunnelPacketDownstreamResume};
    for (size_t i = 0; i < ARRAY_SIZE(packet_events); ++i)
    {
        pid_t child = fork();
        require(child >= 0, "could not fork a packet control guard test");
        if (child == 0)
        {
            path[0]->fnPacketPauseU = path[0]->fnPacketPauseD = unexpectedDelivery;
            path[0]->fnPacketResumeU = path[0]->fnPacketResumeD = unexpectedDelivery;
            packet_events[i](path[0], line);
            _Exit(25);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
                "normal line admitted a packet-only control");
    }

    // Both endpoints have packet handlers. The exact normal line must still reject these directions.
    for (unsigned est = 0; est < 2; ++est)
    {
        pid_t child = fork();
        require(child >= 0, "could not fork normal direction test");
        if (child == 0)
        {
            path[0]->fnInitD = unexpectedDelivery;
            path[0]->fnEstD  = attemptUpstreamEst;
            path[1]->fnInitU = est ? establishDuringInit : attemptDownstreamInit;
            path[1]->fnEstU  = unexpectedDelivery;
            tunnelNextUpstreamInit(path[0], line);
            _Exit(25);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
                est ? "normal line admitted upstream Est" : "normal line admitted downstream Init");
    }
}

static input_result_t attemptPacketBlock(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    // Only the dispatch guard may terminate the child with status 1.
    if (! line->is_packet_line || ! inputHasItem(input) || inputStream(input))
        _Exit(25);
    inputDrop(input);
    return kInputBlocked;
}

static input_result_t leavePacketUnread(tunnel_t *t, line_t *line, input_t *input)
{
    discard t;
    if (! line->is_packet_line || ! inputHasItem(input) || inputStream(input))
        _Exit(25);
    return kInputReady;
}

static void testPacketOwnershipGuards(tunnel_chain_t *chain)
{
    line_t *packet = tunnelchainGetWorkerPacketLine(chain, 0);
    twfRequirePacketHold(packet);
    require(atomicLoadU32Relaxed(&packet->allocation_refs) == 1, "idle packet line has another reference");

    enum
    {
        kRawRelease,
        kSwappedWorkers,
        kDuplicateSlot,
        kForeignChain,
        kWrongRole,
        kExtraHold,
        kExtraReference,
        kPendingTurn
    };
    const char *failures[] = {
        [kRawRelease]     = "raw release disposed of an idle packet line",
        [kSwappedWorkers] = "chain accepted swapped worker packet lines",
        [kDuplicateSlot]  = "chain released a line before detecting a duplicate slot",
        [kForeignChain]   = "chain accepted a foreign packet line for the same worker",
        [kWrongRole]      = "chain accepted a raw line in a packet slot",
        [kExtraHold]      = "chain consumed an outstanding packet delivery hold",
        [kExtraReference] = "chain accepted a retained packet line at teardown",
        [kPendingTurn]    = "chain accepted an outstanding packet progress notification",
    };
    for (unsigned mode = 0; mode < ARRAY_SIZE(failures); ++mode)
    {
        pid_t child = fork();
        require(child >= 0, "could not fork packet ownership test");
        if (child == 0)
        {
            const struct rlimit no_core = {0, 0};
            discard             setrlimit(RLIMIT_CORE, &no_core);
            // Change the chain identity while preserving the actual allocators. An
            // unrelated pool imbalance must not disguise a missing ownership check.
            generic_pool_t *foreign_pools[] = {chain->line_pools[0], chain->line_pools[1]};
            switch (mode)
            {
            case kRawRelease:
                break;
            case kSwappedWorkers:
                chain->packet_lines[0] = chain->packet_lines[1];
                chain->packet_lines[1] = packet;
                break;
            case kDuplicateSlot:
                chain->packet_lines[1] = packet;
                break;
            case kForeignChain:
                packet->pools = foreign_pools;
                break;
            case kWrongRole:
                packet->is_packet_line = false;
                break;
            case kExtraHold:
                ++packet->lifetime_holds;
                break;
            case kExtraReference:
                lineRef(chain->packet_lines[1]);
                break;
            case kPendingTurn: {
                // A notification keeps the packet line linked without taking an extra reference.
                tunnel_t *owner           = chain->tunnels.tuns[0];
                owner->onProtocolProgress = unexpectedDelivery;
                wloopEnterOperation();
                if (! tunnelRequestTurn(owner, packet, true, false) ||
                    ! tunnelNotifyPending(owner, packet, true, kNotifyTurn) || packet->lifetime_holds != 1 ||
                    atomicLoadU32Relaxed(&packet->allocation_refs) != 1)
                    _Exit(25);
                break;
            }
            }
            // A forked child cannot use the parent's worker-local pool even if
            // the guard fails and this line reaches physical reclamation.
            testWorkerUnbindWID();
            forbid_line_release = true;
            if (mode == kRawRelease)
                lineReleaseUnregistered(packet);
            else
                tunnelchainDestroy(chain);
            _Exit(24);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1, failures[mode]);
    }
}

static void testPacketDispatchGuards(tunnel_t *t, line_t *packet)
{
    const char *failures[] = {"an unregistered thread dispatched a packet",
                              "foreign dispatch accessed the wrong worker",
                              "packet line accepted a payload block",
                              "packet line accepted a managed progress check",
                              "packet receiver installed a shared automatic hold",
                              "packet receiver left a whole packet pending"};
    for (unsigned mode = 0; mode < ARRAY_SIZE(failures); ++mode)
    {
        pid_t child = fork();
        require(child >= 0, "could not fork packet dispatch test");
        if (child == 0)
        {
            const struct rlimit no_core = {0, 0};
            discard             setrlimit(RLIMIT_CORE, &no_core);
            if (mode == 4 || mode == 5)
            {
                t->fnPayloadU = mode == 4 ? attemptPacketBlock : leavePacketUnread;
                tunnelUpstreamPayload(t, packet, makePayload());
                _Exit(24);
            }
            if (mode == 3)
            {
                const tunnel_progress_t result = tunnelProduceUpstream(t, packet);
                discard                 result;
                _Exit(24);
            }
            if (mode == 2)
            {
                tunnelHoldUpstreamInput(t, packet);
                _Exit(24);
            }
            if (mode == 1)
                testWorkerBindWID(1);
            else
                testWorkerUnbindWID();
            t->fnPacketPauseU = unexpectedDelivery;
            tunnelPacketUpstreamPause(t, packet);
            _Exit(24);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1, failures[mode]);
    }
}
#endif

int main(void)
{
    testCaseSet("tunnel_bypass_test");
    twf_packet_workers_t workers;
    twfPacketWorkersSetup(&workers);
    testPacketStartupRollback();
#if defined(OS_LINUX)
    testRejectsForeignChain();
    testSelectedCreatorRetirement();
#endif

    node_t    node = {.type = (char *) "TestTunnel"};
    tunnel_t *tunnels[kMaxChainLen];
    tunnel_t *path[kMaxChainLen];
    for (uint16_t i = 0; i < kMaxChainLen; ++i)
    {
        const uint32_t lstate_size = i == 0 ? 1 : i == 255 ? 33 : 0;
        tunnels[i]                 = tunnelCreate(&node, sizeof(packet_lifecycle_anchor_t), lstate_size);
        require(tunnels[i] != NULL, "failed to create tunnel");
        installRecorders(tunnels[i]);
    }
    // The four windows cover the boundary pairs 255/0, 63/64, 127/128 and 191/192.
    const unsigned prefix[] = {7, 255, 0, 1, 63, 64, 2, 127, 128, 3, 191, 192};
    unsigned       slot     = 0;
    for (unsigned i = 0; i < ARRAY_SIZE(prefix); ++i)
        path[slot++] = tunnels[prefix[i]];
    for (unsigned i = 0; i < kMaxChainLen; ++i)
    {
        bool already_added = false;
        for (unsigned j = 0; j < ARRAY_SIZE(prefix); ++j)
            already_added |= i == prefix[j];
        if (! already_added)
            path[slot++] = tunnels[i];
    }
    require(slot == kMaxChainLen, "invalid shuffled path");
    for (unsigned i = 1; i < kMaxChainLen; ++i)
        tunnelBind(path[i - 1], path[i]);
    tunnel_chain_t *chain = twfChainCreateForWorkers(tunnels, ARRAY_SIZE(tunnels), true, ARRAY_SIZE(workers.pools));
#if defined(OS_LINUX)
    testPacketOwnershipGuards(chain);
#endif
    testSingleParticipant(path);
    testFullActivePath(chain, path);
    testAdvisoryPauseResume(chain, path);
    testBoundaryDispatch(chain, tunnels, path);

    testWorkerBindWID(1);
    testTransitionRequiresDestroyedState(chain, path[1], true);
    testRepeatedEst(chain, &path[2]);
    testWorkerBindWID(0);
    testTransitionRequiresDestroyedState(chain, path[1], false);

    line_t *line = lineCreateForTunnel(path[0], 0);
    require(line->pools == chain->line_pools && lineGetWID(line) == 0 && ! line->is_packet_line,
            "tunnel created a line with the wrong pool, worker or role");
    requireAllEnabled(line, path, "new line did not enable every tunnel");
#if defined(OS_LINUX)
    testTemporaryHoldGuards(path[0], line);
    testNormalDirections(path, line);
    testRetirementOwnership(path, line);
#ifdef DEBUG
    testFinishDeferralGuards(path, line);
#endif
#endif

    testFinishQueuesCompanion(path, line);
    testTransparentRoute(path);
    // Use four still-active packet hops after all boundary bypasses.
    testPacketDispatch(chain, &path[ARRAY_SIZE(prefix)]);
#if defined(OS_LINUX)
    testPacketDispatchGuards(path[0], tunnelchainGetWorkerPacketLine(chain, 0));
#endif
    twfChainDestroy(chain);
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        tunnelDestroy(tunnels[i]);
    twfPacketWorkersTeardown(&workers);
    return 0;
}
