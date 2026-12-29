#pragma once

/*
 * Encoding and pressure cases seed specific CIDs, limits, and queue depths.
 * Every participant still joins its own line through dispatch. A per-case
 * observer list keeps every allocation readable after competing closes,
 * including siblings whose pointers the callback removes from the fixture.
 */
#ifdef MUX_OUTPUT_CLIENT
#include "muxclient_fixture.h"
#else
#include "muxserver_fixture.h"
#endif
#include "mux_receive_fixture.h"

typedef struct mux_frame_observer_s
{
    struct mux_frame_observer_s *next;
    line_t                      *line;
    line_t                      *carrier;
    mux_cid_t                    cid;
    bool                         opened;
} mux_frame_observer_t;

typedef struct mux_frame_fixture_s
{
    twf_worker_env_t      env;
    twf_trace_t           trace;
    tunnel_t             *prev, *mux, *next, *relay;
    tunnel_t             *hops[3];
    tunnel_chain_t       *chain;
    line_t               *parent_l, *child_l;
    mux_frame_observer_t *observers;
    uint8_t              *capture;
} mux_frame_fixture_t;

#ifdef MUX_OUTPUT_CLIENT
enum
{
    kReceiveUp = false
};
#else
enum
{
    kReceiveUp = true
};
#endif

static mux_frame_fixture_t *frameFixture;
static bool                 frameSerialPath;
#ifdef MUX_FRAME_TCP_ADAPTER
static bool      frameTcpEndpoint;
static void      frameAttachTcp(tunnel_t *t, line_t *line);
static tunnel_t *frameCreateTcpEndpoint(twf_trace_t *trace);
#endif

/* Keep wire controls separate from the decoded application capture. */
static input_result_t frameConsumeControl(tunnel_t *receiver, line_t *carrier, input_t *input)
{
    sbuf_t     *buf = inputTake(input);
    discard     receiver;
    mux_frame_t frame;
    twfRequire(sbufGetLength(buf) == kMuxFrameLength, "unexpected wire frame");
    muxDecodeFrameHeader(sbufGetRawPtr(buf), &frame);
    twfRequire(frame.flags == kMuxFlagFlowPause || frame.flags == kMuxFlagFlowResume, "unexpected control");
    lineReuseBuffer(carrier, buf);
    return kInputReady;
}

static void frameBlock(mux_frame_fixture_t *f, line_t *line)
{
    tunnelHoldInput(kReceiveUp ? f->next : f->prev, line, kReceiveUp);
}

static void frameUnblock(mux_frame_fixture_t *f, line_t *line)
{
    tunnelReleaseInput(kReceiveUp ? f->next : f->prev, line, kReceiveUp);
}

static buffer_budget_cost_t frameCost(const line_t *line)
{
    return lineQueuedCost(line, kReceiveUp);
}

static size_t frameQueued(const line_t *line)
{
    return lineQueuedPayloadCount(line, kReceiveUp);
}

static line_t *frameLine(mux_frame_fixture_t *f, tunnel_t *creator)
{
    mux_frame_observer_t *item = memoryAllocateZero(sizeof(*item));
    item->line                 = twfObservedLine(creator);
    addresscontextSetOnlyProtocol(lineGetDestinationAddressContext(item->line), IP_PROTO_TCP);
    for (unsigned up = 0; up < 2; ++up)
        twfRequire(item->line->directions[up].budget == &item->line->default_budget &&
                       ! item->line->directions[up].observer && ! item->line->directions[up].owner &&
                       ! lineQueuedCost(item->line, up).charge,
                   "a fresh line inherited a directional binding or charge");
    item->next                 = f->observers;
    f->observers               = item;
    return item->line;
}

static void frameEndpointInit(tunnel_t *next, line_t *line)
{
    twfRequire(lineCanStartWork(line, next), "carrier or service did not reach its endpoint");
}

static tunnel_t *frameEndpoint(twf_trace_t *trace, bool next)
{
#ifdef MUX_FRAME_TCP_ADAPTER
    if (frameTcpEndpoint && next == kReceiveUp)
        return frameCreateTcpEndpoint(trace);
#endif
    if (! next)
        return twfCreatePrevTunnel(trace);
    tunnel_t *endpoint = twfCreateNextTunnel(trace);
    endpoint->fnInitU  = frameEndpointInit;
    return endpoint;
}

static void closeFrameEndpoint(tunnel_t *endpoint, line_t *line)
{
    tunnelCloseFrom(endpoint, line);
}

#ifdef MUX_OUTPUT_CLIENT
typedef mux_frame_fixture_t muxclient_fixture_t;

/* A sibling may open inside a callback. Leave the prepared association
 * with the application owner until its Init reaches the MuxClient slot. */
static void frameChildInit(tunnel_t *t, line_t *line)
{
    const mux_frame_observer_t *start = frameFixture->observers;
    while (start && start->line != line)
        start = start->next;
    twfRequire(start && lineCanStartWork(start->carrier, t), "selected carrier retired before child setup");
    muxclient_lstate_t *child = lineGetState(line, t);
    muxclientLinestateInitialize(t, child, line, true, start->cid);
    child->open_frame_submitted = start->opened;
    twfRequire(muxJoinConnection(lineGetState(start->carrier, t), child),
               "failed to attach the child receive direction");
}

static line_t *frameChild(mux_frame_fixture_t *f, line_t *parent, mux_cid_t cid, bool opened)
{
    line_t *line          = frameLine(f, f->prev);
    f->observers->carrier = parent;
    f->observers->cid     = cid;
    f->observers->opened  = opened;
#ifdef MUX_FRAME_TCP_ADAPTER
    if (frameTcpEndpoint)
        frameAttachTcp(f->prev, line);
#endif
    tunnelNextUpstreamInit(f->prev, line);
    return line;
}

static line_t *frameParent(mux_frame_fixture_t *f)
{
    line_t             *line   = frameLine(f, f->mux);
    muxclient_lstate_t *parent = lineGetState(line, f->mux);
    muxclientLinestateInitialize(f->mux, parent, line, false, 0);
    muxclientRegisterParent(tunnelGetState(f->mux), parent);
    tunnelNextUpstreamInit(f->mux, line);
    return line;
}

#else
typedef mux_frame_fixture_t muxserver_fixture_t;

static void frameParentInit(tunnel_t *t, line_t *line)
{
    /* Budget tests reserve the exact synthetic capacity before Init. */
    muxserverLinestateInitialize(t, lineGetState(line, t), line, false, 0);
}

static line_t *frameParent(mux_frame_fixture_t *f)
{
    line_t *line = frameLine(f, f->prev);
    tunnelNextUpstreamInit(f->prev, line);
    return line;
}

static line_t *frameChild(mux_frame_fixture_t *f, line_t *parent, mux_cid_t cid, bool opened)
{
    line_t             *line  = frameLine(f, f->mux);
    muxserver_lstate_t *child = lineGetState(line, f->mux);
    muxserverLinestateInitialize(f->mux, child, line, true, cid);
    discard opened;
    twfRequire(muxJoinConnection(lineGetState(parent, f->mux), child), "failed to attach the child receive direction");
    tunnelNextUpstreamInit(f->mux, line);
    muxWatchChild(child);
    return line;
}
#endif

static void frameStart(mux_frame_fixture_t *f, mux_cid_t cid)
{
    frameFixture = f;
    f->observers = NULL;
    f->prev      = frameEndpoint(&f->trace, false);
    f->next      = frameEndpoint(&f->trace, true);
    /* Exercise carrier pressure through a real indexed relay, including
     * the synthetic transport used for the repeated-signal cases. */
    f->relay = tunnelCreate(NULL, 0, 0);
    twfRequire(f->relay != NULL, "failed to create carrier relay");
    tunnel_t *slots[]    = {f->prev, f->mux, f->relay, f->next, NULL, NULL, NULL};
    uint16_t  slot_count = 4;
    // Number the optional child relays in delivery order in both roles.
    tunnel_t *child_edge = f->mux;
    memoryZero(f->hops, sizeof(f->hops));
    if (frameSerialPath)
    {
        for (size_t i = 0; i < ARRAY_SIZE(f->hops); ++i)
        {
            tunnel_t *hop = tunnelCreate(NULL, 0, 0);
            twfRequire(hop != NULL, "failed to create a child relay");
            f->hops[i] = slots[slot_count++] = hop;
            if (kReceiveUp)
                tunnelBind(child_edge, hop);
            else
                tunnelBind(hop, child_edge);
            child_edge = hop;
        }
    }
#ifdef MUX_OUTPUT_CLIENT
    tunnelBind(f->prev, child_edge);
    tunnelBind(f->mux, f->relay);
    tunnelBind(f->relay, f->next);
    muxclientTestBind(f->mux);
    f->mux->fnInitU = frameChildInit;
#else
    tunnelBind(f->prev, f->relay);
    tunnelBind(f->relay, f->mux);
    tunnelBind(child_edge, f->next);
    muxserverTestBind(f->mux);
    f->mux->fnInitU = frameParentInit;
#endif
    f->chain    = twfChainCreate(slots, slot_count, false);
    f->parent_l = frameParent(f);
    f->child_l  = frameChild(f, f->parent_l, cid, false);
}

static void frameQuiesce(mux_frame_fixture_t *f)
{
    muxTestQuiesceWorker(f->mux, &f->env.worker);
}

static void frameDrain(mux_frame_fixture_t *f)
{
    muxTestDrainWorker(f->mux, &f->env.worker);
    // The synthetic previous endpoint owns borrowed carriers or applications.
    for (mux_frame_observer_t *item = f->observers; item; item = item->next)
        if (lineIsAlive(item->line) && item->line->creator == f->prev)
            tunnelFailLine(f->prev, item->line);
    f->mux->onWorkerStop(f->mux, 0, wwLifecycleProcessShutdown());
}

/* A second settings probe can share this worker. Destroy its already
 * retired lines without ending the worker's other chain. */
static void frameDestroy(mux_frame_fixture_t *f)
{
    frameFixture = NULL;
#ifdef MUX_OUTPUT_CLIENT
    muxclient_tstate_t *ts = tunnelGetState(f->mux);
#else
    muxserver_tstate_t *ts = tunnelGetState(f->mux);
#endif
    muxReactiveWorkerCheck(&ts->worker_states[0].reactive);
    muxMemoryCheckEmpty(&ts->memory_budget);
    while (f->observers)
    {
        mux_frame_observer_t *item = f->observers;
        f->observers               = item->next;
        twfReleaseObservedLine(item->line);
        memoryFree(item);
    }
    twfRequireNoLeakedBuffers();
    twfChainDestroy(f->chain);
    tunnelDestroy(f->prev);
    tunnelDestroy(f->relay);
    for (size_t i = 0; i < ARRAY_SIZE(f->hops); ++i)
        if (f->hops[i])
            tunnelDestroy(f->hops[i]);
    tunnelDestroy(f->next);
}

static void fixtureTeardown(mux_frame_fixture_t *f)
{
    if (f->env.worker.dispatch.phase != kDispatchDraining)
        frameDrain(f);
    frameDestroy(f);
    memoryFree(f->capture);
    tunnelDestroy(f->mux);
    twfWorkerEnvTeardown(&f->env);
}
