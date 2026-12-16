/*
 * Covers: normal transparent forwarding and permanent worker packet bypass.
 * Setup: A 256-tunnel chain with shuffled link order, real line pools, and one bound
 * logical worker. The fixture owns normal lines; the chain owns its packet line.
 * Checks: default/explicit/context dispatch across all four mask words, consecutive boundary skips,
 * line isolation and reuse, normal Init/Est directions, repeatable Est and advisory Pause/Resume, Finish ownership,
 * packet publication and the certified packet enqueue boundary. Normal relays clear state once and stay in the
 * route until Finish. Debug rejects dirty state. No network or concurrency claim. CTest: waterwall.tunnel_bypass_unit
 */
#include "wwapi.h"

#include "test_assert.h"

#if defined(OS_LINUX)
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#define require(condition, message) TEST_REQUIRE(TEST_FAILURE_EXIT, condition, message)

enum
{
    kInit,
    kEst,
    kFin,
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
        require(line->dispatch_depth == kMaxChainLen - 1, "payload skipped a transparent forwarding frame");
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
RECORD_EVENT(recordFinU, kFin, true)
RECORD_EVENT(recordFinD, kFin, false)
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

static void recordPayloadU(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    recordPayload(t, line, buf, true);
}

static void recordPayloadD(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    recordPayload(t, line, buf, false);
}

static void installRecorders(tunnel_t *t)
{
    t->fnInitU    = recordInitU;
    t->fnInitD    = recordInitD;
    t->fnEstU     = recordEstU;
    t->fnEstD     = recordEstD;
    t->fnFinU     = recordFinU;
    t->fnFinD     = recordFinD;
    t->fnPauseU   = recordPauseU;
    t->fnPauseD   = recordPauseD;
    t->fnResumeU  = recordResumeU;
    t->fnResumeD  = recordResumeD;
    t->fnPayloadU = recordPayloadU;
    t->fnPayloadD = recordPayloadD;
}

static sbuf_t *makePayload(void)
{
    sbuf_t *buf = sbufCreate(1);
    sbufSetLength(buf, 1);
    sbufGetMutablePtr(buf)[0] = 0xA5;
    expected_payload          = buf;
    return buf;
}

static void requireAllEnabled(const line_t *line, const char *message)
{
    for (size_t word = 0; word < ARRAY_SIZE(line->active_tunnels_mask); ++word)
        require(line->active_tunnels_mask[word] == UINT64_MAX, message);
}

static void requireOnlyBypassed(const line_t *line, tunnel_t **tunnels, const bool *bypassed)
{
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        require(tunnelIsActiveForLine(tunnels[i], line) == ! bypassed[i],
                "bypassing one tunnel changed another index or mask word");
    for (unsigned word = 0; word < ARRAY_SIZE(line->active_tunnels_mask); ++word)
    {
        uint64_t expected = UINT64_MAX;
        for (unsigned bit = 0; bit < 64 && word * 64 + bit < kMaxChainLen; ++bit)
            if (bypassed[word * 64 + bit])
                expected &= ~(UINT64_C(1) << bit);
        require(line->active_tunnels_mask[word] == expected, "bypass cleared the wrong mask word or bit");
    }
}

static void testDispatch(line_t *line, tunnel_t **path, unsigned disabled)
{
    const struct
    {
        TunnelFlowRoutineInit direct[2];
        TunnelFlowRoutineInit neighbor[2];
        TunnelFlowRoutineInit defaults[2];
    } events[] = {
        {{tunnelDownStreamInit, tunnelUpStreamInit},
         {tunnelPrevDownStreamInit, tunnelNextUpStreamInit},
         {NULL, tunnelDefaultUpStreamInit}},
        {{tunnelDownStreamEst, tunnelUpStreamEst},
         {tunnelPrevDownStreamEst, tunnelNextUpStreamEst},
         {tunnelDefaultDownStreamEst, NULL}},
        {{tunnelDownStreamFin, tunnelUpStreamFin},
         {tunnelPrevDownStreamFinish, tunnelNextUpStreamFinish},
         {tunnelDefaultDownStreamFinish, tunnelDefaultUpStreamFin}},
        {{tunnelDownStreamPause, tunnelUpStreamPause},
         {tunnelPrevDownStreamPause, tunnelNextUpStreamPause},
         {tunnelDefaultDownStreamPause, tunnelDefaultUpStreamPause}},
        {{tunnelDownStreamResume, tunnelUpStreamResume},
         {tunnelPrevDownStreamResume, tunnelNextUpStreamResume},
         {tunnelDefaultDownStreamResume, tunnelDefaultUpStreamResume}},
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
            for (unsigned mode = 0; mode < 4; ++mode)
            {
                deliveries = 0;
                if (event == kPayload)
                {
                    sbuf_t *buf = makePayload();
                    if (mode == 0)
                        (up ? tunnelUpStreamPayload : tunnelDownStreamPayload)(initial, line, buf);
                    else if (mode == 1)
                        (up ? tunnelNextUpStreamPayload : tunnelPrevDownStreamPayload)(sender, line, buf);
                    else if (mode == 2)
                        (up ? tunnelDefaultUpStreamPayload : tunnelDefaultDownStreamPayload)(sender, line, buf);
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
                    context_t context = {.line   = line,
                                         .init   = event == kInit,
                                         .est    = event == kEst,
                                         .fin    = event == kFin,
                                         .pause  = event == kPause,
                                         .resume = event == kResume};
                    (up ? contextApplyOnTunnelU : contextApplyOnTunnelD)(&context, initial);
                }
                require(deliveries == 1, "event was not delivered");
            }
        }
    }
}

/* Repeated Init and Finish on a single mask are packet-line operations.
 * These independent fixtures own their packet lines like chain teardown. */
static line_t *createPacketFixture(tunnel_chain_t *chain)
{
    line_t *packet         = lineCreate(chain->line_pools, 0);
    packet->is_packet_line = true;
    return packet;
}

static void testBoundaryDispatch(tunnel_chain_t *chain, tunnel_t **tunnels, tunnel_t **path)
{
    // Windows cover interior index pairs 255/0, 63/64, 127/128 and 191/192.
    for (unsigned window = 0; window < 8; window += 2)
    {
        line_t *line                   = createPacketFixture(chain);
        line_t *other                  = createPacketFixture(chain);
        bool    bypassed[kMaxChainLen] = {false};
        requireAllEnabled(line, "new line did not enable every tunnel");
        requireAllEnabled(other, "independent line did not enable every tunnel");
        testDispatch(line, &path[window], 0);
        for (unsigned disabled = 1; disabled <= 2; ++disabled)
        {
            tunnel_t *t = path[window + disabled];
            tunnelBypassLine(t, line);
            tunnelBypassLine(t, line);
            bypassed[t->chain_index] = true;
            requireOnlyBypassed(line, tunnels, bypassed);
            testDispatch(line, &path[window], disabled);
            requireAllEnabled(other, "bypass affected another line");
            testDispatch(other, &path[window], 0);
        }
        lineDestroy(other);
        line_t *retired = line;
        lineDestroy(line);
        line = createPacketFixture(chain);
#if BYPASS_GENERIC_POOL != 1
        require(line == retired, "fixture did not exercise pooled line reuse");
#endif
        discard retired;
        requireAllEnabled(line, "pooled line retained disabled tunnels");
        lineDestroy(line);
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
    require(tunnelIsActiveForLine(t, line), "full active path reached a disabled tunnel");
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

FORWARD_EVENT(forwardInitU, kInit, true, tunnelNextUpStreamInit)
FORWARD_EVENT(forwardInitD, kInit, false, tunnelPrevDownStreamInit)
FORWARD_EVENT(forwardEstU, kEst, true, tunnelNextUpStreamEst)
FORWARD_EVENT(forwardEstD, kEst, false, tunnelPrevDownStreamEst)
FORWARD_EVENT(forwardFinU, kFin, true, tunnelNextUpStreamFinish)
FORWARD_EVENT(forwardFinD, kFin, false, tunnelPrevDownStreamFinish)
FORWARD_EVENT(forwardPauseU, kPause, true, tunnelNextUpStreamPause)
FORWARD_EVENT(forwardPauseD, kPause, false, tunnelPrevDownStreamPause)
FORWARD_EVENT(forwardResumeU, kResume, true, tunnelNextUpStreamResume)
FORWARD_EVENT(forwardResumeD, kResume, false, tunnelPrevDownStreamResume)

static void forwardPayload(tunnel_t *t, line_t *line, sbuf_t *buf, bool upstream)
{
    if (visitForwardingTunnel(t, line, kPayload, upstream))
    {
        recordPayload(t, line, buf, upstream);
        return;
    }
    (upstream ? tunnelNextUpStreamPayload : tunnelPrevDownStreamPayload)(t, line, buf);
}

static void forwardPayloadU(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    forwardPayload(t, line, buf, true);
}

static void forwardPayloadD(tunnel_t *t, line_t *line, sbuf_t *buf)
{
    forwardPayload(t, line, buf, false);
}

static void testFullActivePath(tunnel_chain_t *chain, tunnel_t **path)
{
    forwarding_path = path;
    for (unsigned i = 0; i < kMaxChainLen; ++i)
    {
        path[i]->fnInitU    = forwardInitU;
        path[i]->fnInitD    = forwardInitD;
        path[i]->fnEstU     = forwardEstU;
        path[i]->fnEstD     = forwardEstD;
        path[i]->fnFinU     = forwardFinU;
        path[i]->fnFinD     = forwardFinD;
        path[i]->fnPauseU   = forwardPauseU;
        path[i]->fnPauseD   = forwardPauseD;
        path[i]->fnResumeU  = forwardResumeU;
        path[i]->fnResumeD  = forwardResumeD;
        path[i]->fnPayloadU = forwardPayloadU;
        path[i]->fnPayloadD = forwardPayloadD;
    }
    const TunnelFlowRoutineInit events[][2] = {
        {tunnelDownStreamInit, tunnelUpStreamInit},
        {tunnelDownStreamEst, tunnelUpStreamEst},
        {tunnelDownStreamFin, tunnelUpStreamFin},
        {tunnelDownStreamPause, tunnelUpStreamPause},
        {tunnelDownStreamResume, tunnelUpStreamResume},
    };
    for (unsigned up = 0; up < 2; ++up)
    {
        for (unsigned event = 0; event <= kPayload; ++event)
        {
            line_t *line      = createPacketFixture(chain);
            expected_line     = line;
            expected_tunnel   = path[up ? kMaxChainLen - 1 : 0];
            expected_event    = event;
            expected_upstream = up != 0;
            forwarding_visits = deliveries = 0;
            lineRef(line);
            if (event == kPayload)
                (up ? tunnelUpStreamPayload
                    : tunnelDownStreamPayload)(path[up ? 0 : kMaxChainLen - 1], line, makePayload());
            else
                events[event][up](path[up ? 0 : kMaxChainLen - 1], line);
            require(forwarding_visits == kMaxChainLen && deliveries == 1,
                    "full active path did not visit all 256 tunnels");
            require(lineIsAlive(line), "full packet path unexpectedly destroyed its line");
            requireAllEnabled(line, "full active path disabled a tunnel");
            lineDestroy(line);
            lineUnref(line);
        }
    }
    /* The creator is already attached. Drive all 255 receivers through
     * Init and verify every mask word clears on the return traversal. */
    line_t *flow = lineCreateForTunnel(path[0], 0);
    lineRef(flow);
    expected_line     = flow;
    expected_tunnel   = path[kMaxChainLen - 1];
    expected_event    = kInit;
    expected_upstream = true;
    forwarding_visits = 1;
    deliveries        = 0;
    tunnelNextUpStreamInit(path[0], flow);
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        require(lineTunnelIsAttached(flow, path[i]), "Init omitted a normal participant");
    expected_tunnel   = path[0];
    expected_event    = kFin;
    expected_upstream = false;
    forwarding_visits = 1;
    deliveries        = 0;
    tunnelCloseFrom(path[kMaxChainLen - 1], flow, NULL);
    require(! lineIsAlive(flow) && forwarding_visits == kMaxChainLen && deliveries == 1,
            "full normal close did not retire the chain");
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        require(! lineTunnelIsAttached(flow, path[i]), "Finish missed a mask word");
    lineUnref(flow);
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        installRecorders(path[i]);
}

static void establishDuringInit(tunnel_t *t, line_t *line)
{
    tunnelPrevDownStreamEst(t, line);
}

static void acceptInit(tunnel_t *t, line_t *line)
{
    require(lineTunnelIsAttached(line, t), "tail did not attach on Init");
}

static void markEstablished(tunnel_t *t, line_t *line)
{
    record(t, line, kEst, false);
    lineMarkEstablished(line);
}

static void testRepeatedEst(tunnel_chain_t *chain, tunnel_t **path)
{
    line_t *line = createPacketFixture(chain);
    require(! lineIsEstablished(line), "new line was already established");
    path[0]->fnEstD   = markEstablished; // Model a listener consuming transport notifications.
    path[1]->fnEstD   = tunnelDefaultDownStreamEst;
    expected_tunnel   = path[0];
    expected_line     = line;
    expected_event    = kEst;
    expected_upstream = false;

    for (unsigned notification = 0; notification < 3; ++notification)
    {
        if (notification == 2)
            tunnelBypassLine(path[1], line);
        deliveries = 0;
        tunnelPrevDownStreamEst(path[2], line);
        require(deliveries == 1 && lineIsEstablished(line), "repeated Est was lost or changed establishment");
    }

    lineDestroy(line);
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
                (expected_upstream ? tunnelNextUpStreamPayload
                                   : tunnelPrevDownStreamPayload)(sender, line, makePayload());
            else if (events[i] == kPause)
                (up ? tunnelNextUpStreamPause : tunnelPrevDownStreamPause)(sender, line);
            else
                (up ? tunnelNextUpStreamResume : tunnelPrevDownStreamResume)(sender, line);
            require(deliveries == 1, "transparent defaults lost an advisory signal or payload");
        }
    }
}

static void testAdvisoryPauseResume(tunnel_chain_t *chain, tunnel_t **path)
{
    line_t *line = createPacketFixture(chain);
    for (unsigned i = 1; i <= 2; ++i)
    {
        path[i]->fnPauseU   = tunnelDefaultUpStreamPause;
        path[i]->fnPauseD   = tunnelDefaultDownStreamPause;
        path[i]->fnResumeU  = tunnelDefaultUpStreamResume;
        path[i]->fnResumeD  = tunnelDefaultDownStreamResume;
        path[i]->fnPayloadU = tunnelDefaultUpStreamPayload;
        path[i]->fnPayloadD = tunnelDefaultDownStreamPayload;
    }

    checkAdvisoryPauseResume(line, path[0], path[3]);
    requireAllEnabled(line, "transparent notification forwarding bypassed an active tunnel");
    lineDestroy(line);
    installRecorders(path[1]);
    installRecorders(path[2]);
}

static void releaseRelay(tunnel_t *t, line_t *line)
{
    require(line == transparent_line && ! lineCanStartWork(line, t), "cleanup ran with protocol admission open");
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
    tunnelNextUpStreamInit(t, line);
    tunnelMakeTransparent(t, line, releaseRelay);
}

static void requireReclaimed(line_t *line)
{
    require(! lineIsAlive(line) && linePendingDispatchCount(line) == 0 && atomicLoadU32Relaxed(&line->refc) == 1,
            "terminal delivery retained the line or a queued reference");
    generic_pool_t *pool = line->pools[0];
    const size_t    used = genericpoolGetInUse(pool);
    lineUnref(line);
    require(genericpoolGetInUse(pool) + 1 == used, "last reference failed to reclaim one line");
}

static void testTransparentRoute(tunnel_t **path)
{
    tunnel_t *owner = path[0];
    tunnel_t *tail  = path[kMaxChainLen - 1];
    for (unsigned i = 1; i + 1 < kMaxChainLen; ++i)
        path[i]->fnInitU = relayInit;
    tail->fnInitU = establishDuringInit;
    owner->fnEstD = markEstablished;

    line_t *other = lineCreateForTunnel(owner, 0);
    lineRef(other);
    tunnelNextUpStreamInit(owner, other);

    uintptr_t previous = 0;
    for (unsigned up = 0; up < 2; ++up)
    {
        line_t *line = lineCreateForTunnel(owner, 0);
#if BYPASS_GENERIC_POOL != 1
        require(up == 0 || (uintptr_t) line == previous, "normal line was not reused from the pool");
#endif
        previous = (uintptr_t) line;
        lineRef(line);
        requireAllEnabled(line, "pooled normal line retained a disabled protocol");
        transparent_line  = line;
        expected_line     = line;
        expected_tunnel   = owner;
        expected_event    = kEst;
        expected_upstream = false;
        relay_cleanups = deliveries = 0;
        tunnelNextUpStreamInit(owner, line);
        require(deliveries == 1 && lineIsEstablished(line), "Est queued before transition missed the owner");
        require(relay_cleanups == kMaxChainLen - 2, "wrong relay cleanup count during Init");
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
            tunnelPrevDownStreamEst(tail, line);
            require(deliveries == 1, "transparent relay lost a repeated Est");
        }
        checkAdvisoryPauseResume(line, owner, tail);
        require(linePendingDispatchCount(line) == 0 && line->dispatch_depth == 0, "line failed to go idle");

        expected_line     = other;
        expected_tunnel   = path[1];
        expected_event    = kPayload;
        expected_upstream = true;
        deliveries        = 0;
        tunnelNextUpStreamPayload(owner, other, makePayload());
        require(deliveries == 1 && lineCanStartWork(other, path[1]), "transparency changed another line");
        checkAdvisoryPauseResume(line, owner, tail);

        expected_tunnel   = up ? tail : owner;
        expected_event    = kFin;
        expected_upstream = up != 0;
        deliveries        = 0;
        tunnelCloseFrom(up ? owner : tail, line, NULL);
        require(deliveries == 1 && relay_cleanups == kMaxChainLen - 2, "Finish lost a hop or repeated cleanup");
        for (unsigned i = 0; i < kMaxChainLen; ++i)
            require(! lineTunnelIsAttached(line, path[i]) && ! tunnelIsTransparentForLine(path[i], line),
                    "Finish left a live or transparent slot");
        transparent_line = NULL;
        requireReclaimed(line);
    }
    discard previous;

    expected_line     = other;
    expected_tunnel   = path[1];
    expected_event    = kFin;
    expected_upstream = true;
    deliveries        = 0;
    tunnelCloseFrom(owner, other, NULL);
    require(deliveries == 1, "active companion lost its protocol Finish");
    requireReclaimed(other);
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        installRecorders(path[i]);
}

static void testTransitionRequiresDestroyedState(tunnel_chain_t *chain, tunnel_t *t, bool packet)
{
    line_t *line = packet ? createPacketFixture(chain) : lineCreateForTunnel(t->prev, 0);
    if (! packet)
    {
        t->fnInitU = acceptInit;
        tunnelNextUpStreamInit(t->prev, line);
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
                tunnelMakeTransparent(t, line, NULL);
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
        require(! tunnelIsActiveForLine(t, line), "destroyed packet state could not be bypassed");
        lineDestroy(line);
    }
    else
    {
        lineRef(line);
        tunnelMakeTransparent(t, line, NULL);
        require(tunnelIsTransparentForLine(t, line), "clean slot could not become transparent");
        tunnelCloseFrom(t->prev, line, NULL);
        requireReclaimed(line);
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

static void unexpectedCleanup(tunnel_t *t, line_t *line)
{
    discard t;
    discard line;
    require(false, "coalesced request repeated a received Finish cleanup");
}

static void pauseCompanion(tunnel_t *t, line_t *line)
{
    if (line == finishing_line)
    {
        tunnelPrevDownStreamPause(t, companion_line);
        require(deliveries == 0 && linePendingDispatchCount(companion_line) == 1,
                "a companion interrupted received Finish");
    }
}

static void closeAfterCompanionFinish(tunnel_t *t, line_t *line)
{
    record(t, line, kPause, false);
    /* The observer holds the allocation. Its former slot already retired. */
    require(! lineIsAlive(finishing_line), "a companion ran before the original Finish settled");
    tunnelCloseFrom(t, finishing_line, unexpectedCleanup);
    tunnelCloseFrom(t, finishing_line, unexpectedCleanup);
    require(! lineTunnelIsAttached(finishing_line, t), "a late close reopened the retired slot");
}

/* A -> B -> C on line 1. As B forwards Finish to C, C sends Pause to B
 * on line 2. B on line 1 remains responsible for its own retirement. */
static void testFinishQueuesCompanion(tunnel_t **path, line_t *line)
{
    finishing_line = line;
    companion_line = lineCreateForTunnel(path[1], 0);
    lineRef(line);
    lineRef(companion_line);
    path[1]->fnInitU  = tunnelNextUpStreamInit;
    path[1]->fnFinU   = tunnelNextUpStreamFinish;
    path[1]->fnPauseD = closeAfterCompanionFinish;
    path[2]->fnInitU  = acceptInit;
    path[2]->fnFinU   = pauseCompanion;
    tunnelNextUpStreamInit(path[1], companion_line);
    tunnelNextUpStreamInit(path[0], line);
    expected_tunnel   = path[1];
    expected_line     = companion_line;
    expected_event    = kPause;
    expected_upstream = false;
    deliveries        = 0;
    tunnelCloseFrom(path[0], line, NULL);
    require(deliveries == 1 && lineCanStartWork(companion_line, path[1]), "queued Pause disturbed its own line");
    finishing_line = NULL;
    requireReclaimed(line);
    tunnelCloseFrom(path[1], companion_line, NULL);
    requireReclaimed(companion_line);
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

static void attemptDownstreamInit(tunnel_t *t, line_t *line)
{
    tunnelPrevDownStreamInit(t, line);
    _Exit(24); // Even a deferred attempt must fail before returning to the sender.
}

static void attemptUpstreamEst(tunnel_t *t, line_t *line)
{
    tunnelNextUpStreamEst(t, line);
    _Exit(24);
}

static void attemptForeignClose(tunnel_t *t, line_t *line)
{
    tunnelCloseFrom(t->prev, line, unexpectedDelivery);
    _Exit(24);
}

static void attemptForeignTransparency(tunnel_t *t, line_t *line)
{
    tunnelNextUpStreamInit(t, line);
    tunnelMakeTransparent(t->next, line, unexpectedDelivery);
    _Exit(24);
}

static void attemptNormalBypass(tunnel_t *t, line_t *line)
{
    tunnelBypassLine(t, line);
    _Exit(24);
}

static void attemptCloseDuringFinish(tunnel_t *t, line_t *line)
{
    tunnelCloseFrom(t, line, unexpectedDelivery);
    _Exit(24);
}

static void testRetirementOwnership(tunnel_t **path, line_t *line)
{
    const struct
    {
        TunnelFlowRoutineInit init;
        TunnelFlowRoutineFin  finish;
        const char           *failure;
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
            path[1]->fnInitU = cases[i].init;
            path[1]->fnFinU  = cases[i].finish;
            path[2]->fnInitU = acceptInit;
            tunnelNextUpStreamInit(path[0], line);
            tunnelCloseFrom(path[0], line, NULL);
            _Exit(25);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1, cases[i].failure);
    }
}

static void testNormalDirections(tunnel_t **path, line_t *line)
{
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
            tunnelNextUpStreamInit(path[0], line);
            _Exit(25);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
                est ? "normal line admitted upstream Est" : "normal line admitted downstream Init");
    }
}

static void testDispatchRequiresOwner(tunnel_t *t, line_t *packet)
{
    for (unsigned registered = 0; registered < 2; ++registered)
    {
        pid_t child = fork();
        require(child >= 0, "could not fork worker ownership test");
        if (child == 0)
        {
            const struct rlimit no_core = {0, 0};
            discard             setrlimit(RLIMIT_CORE, &no_core);
            workerUnbindCurrentThread();
            worker_t workers[2]  = {{.wid = 0}, {.wid = 1}};
            GSTATE.workers       = workers;
            GSTATE.workers_count = 2;
            if (registered)
                workerBindCurrentThread(&workers[1]);
            t->fnPauseU = unexpectedDelivery;
            tunnelUpStreamPause(t, packet);
            _Exit(24);
        }
        int status;
        require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 1,
                "foreign dispatch accessed the wrong worker or failed to reject the sender");
    }
}
#endif

int main(void)
{
    testCaseSet("tunnel_bypass_test");
    worker_t worker         = {.wid = 0};
    GSTATE.workers          = &worker;
    GSTATE.workers_count    = 1;
    GSTATE.flag_initialized = true;
    workerBindCurrentThread(&worker);

    node_t          node  = {.type = (char *) "TestTunnel"};
    tunnel_chain_t *chain = tunnelchainCreate(1);
    tunnel_t       *tunnels[kMaxChainLen];
    tunnel_t       *path[kMaxChainLen];
    uint32_t        offset = 0;
    for (uint16_t i = 0; i < kMaxChainLen; ++i)
    {
        const uint32_t lstate_size = i == 0 ? 1 : i == 255 ? 33 : 0;
        tunnels[i]                 = tunnelCreate(&node, sizeof(packet_lifecycle_anchor_t), lstate_size);
        require(tunnels[i] != NULL, "failed to create tunnel");
        tunnelchainInsert(chain, tunnels[i]);
        tunnels[i]->onIndex(tunnels[i], i, &offset);
        installRecorders(tunnels[i]);
    }
    const unsigned prefix[] = {7, 255, 0, 63, 64, 127, 128, 191, 192};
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
    chain->contains_packet_node = true;
    chain->masterpool_line_pool = masterpoolCreateWithCapacity(4);
    uint32_t line_item_size;
    require(tunnelchainTryComputeLineItemSize(chain->sum_line_state_size, &line_item_size),
            "failed to compute line pool item size");
    chain->line_pools[0] =
        genericpoolCreateWithDefaultCacheAlignedAllocatorAndCapacity(chain->masterpool_line_pool, line_item_size, 4);
    require(chain->line_pools[0] != NULL, "failed to create line pool");
    chain->packet_lines    = memoryAllocate(sizeof(*chain->packet_lines));
    chain->packet_lines[0] = createPacketFixture(chain);

    testBoundaryDispatch(chain, tunnels, path);
    testFullActivePath(chain, path);
    testTransitionRequiresDestroyedState(chain, path[1], true);
    testTransitionRequiresDestroyedState(chain, path[1], false);
    testRepeatedEst(chain, path);
    testAdvisoryPauseResume(chain, path);

    line_t *line = lineCreateForTunnel(path[0], 0);
    require(line->pools == chain->line_pools && lineGetWID(line) == 0 && ! line->is_packet_line,
            "tunnel created a line with the wrong pool, worker or role");
    requireAllEnabled(line, "new line did not enable every tunnel");
#if defined(OS_LINUX)
    testNormalDirections(path, line);
    testRetirementOwnership(path, line);
#endif

    testFinishQueuesCompanion(path, line);
    testTransparentRoute(path);
    testPacketDispatch(chain, path);
#if defined(OS_LINUX)
    testDispatchRequiresOwner(path[0], chain->packet_lines[0]);
#endif
    tunnelchainDestroy(chain);
    for (unsigned i = 0; i < kMaxChainLen; ++i)
        tunnelDestroy(tunnels[i]);
    workerUnbindCurrentThread();
    GSTATE = (ww_global_state_t) {0};
    return 0;
}
