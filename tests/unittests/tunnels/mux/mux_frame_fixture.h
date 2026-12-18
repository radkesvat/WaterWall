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

typedef struct mux_frame_observer_s
{
    struct mux_frame_observer_s *next;
    line_t                      *line;
    tunnel_t                    *endpoint;
} mux_frame_observer_t;

typedef struct mux_frame_fixture_s
{
    twf_worker_env_t      env;
    twf_trace_t           trace;
    tunnel_t             *prev, *mux, *next, *relay;
    tunnel_chain_t       *chain;
    line_t               *parent_l, *child_l;
    mux_frame_observer_t *observers;
    uint8_t              *capture;
} mux_frame_fixture_t;

static line_t *frameLine(mux_frame_fixture_t *f, tunnel_t *creator)
{
    mux_frame_observer_t *item = memoryAllocate(sizeof(*item));
    item->line                 = twfObservedLine(creator);
    item->endpoint             = creator == f->prev ? f->prev : f->next;
    item->next                 = f->observers;
    f->observers               = item;
    return item->line;
}

static void frameEndpointInit(tunnel_t *next, line_t *line)
{
    twfRequire(lineCanStartWork(line, next), "carrier or service did not reach its endpoint");
}

static void closeFrameEndpoint(tunnel_t *endpoint, line_t *line)
{
    tunnelCloseFrom(endpoint, line, NULL);
}

#ifdef MUX_OUTPUT_CLIENT
typedef mux_frame_fixture_t muxclient_fixture_t;

/* A sibling may open inside a callback. Leave the prepared association
 * with the application owner until its Init reaches the MuxClient slot. */
typedef struct mux_frame_start_s
{
    line_t   *carrier;
    mux_cid_t cid;
    bool      paused;
} mux_frame_start_t;

static void frameChildInit(tunnel_t *t, line_t *line)
{
    mux_frame_start_t start = *(mux_frame_start_t *) lineGetState(line, t->prev);
    lineZeroState(lineGetState(line, t->prev), sizeof(start));
    twfRequire(lineCanStartWork(start.carrier, t), "selected carrier retired before child setup");
    muxclient_lstate_t *child = lineGetState(line, t);
    muxclientLinestateInitialize(t, child, line, true, start.cid);
    child->paused               = start.paused;
    child->open_frame_submitted = start.paused;
    muxclientJoinConnection(lineGetState(start.carrier, t), child);
}

static line_t *frameChild(mux_frame_fixture_t *f, line_t *parent, mux_cid_t cid, bool paused)
{
    line_t *line                                       = frameLine(f, f->prev);
    *(mux_frame_start_t *) lineGetState(line, f->prev) = (mux_frame_start_t) {parent, cid, paused};
    tunnelNextUpStreamInit(f->prev, line);
    return line;
}

static line_t *frameParent(mux_frame_fixture_t *f)
{
    line_t             *line   = frameLine(f, f->mux);
    muxclient_lstate_t *parent = lineGetState(line, f->mux);
    muxclientLinestateInitialize(f->mux, parent, line, false, 0);
    muxclientRegisterParent(tunnelGetState(f->mux), parent);
    tunnelNextUpStreamInit(f->mux, line);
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
    tunnelNextUpStreamInit(f->prev, line);
    return line;
}

static line_t *frameChild(mux_frame_fixture_t *f, line_t *parent, mux_cid_t cid, bool paused)
{
    line_t             *line  = frameLine(f, f->mux);
    muxserver_lstate_t *child = lineGetState(line, f->mux);
    muxserverLinestateInitialize(f->mux, child, line, true, cid);
    child->paused = paused;
    muxserverJoinConnection(lineGetState(parent, f->mux), child);
    tunnelNextUpStreamInit(f->mux, line);
    return line;
}
#endif

static void frameStart(mux_frame_fixture_t *f, mux_cid_t cid)
{
    f->observers = NULL;
#ifdef MUX_OUTPUT_CLIENT
    f->prev = twfCreatePrevTunnelWithState(&f->trace, sizeof(mux_frame_start_t));
#else
    f->prev = twfCreatePrevTunnel(&f->trace);
#endif
    f->next          = twfCreateNextTunnel(&f->trace);
    f->next->fnInitU = frameEndpointInit;
    /* Exercise carrier pressure through a real indexed relay, including
     * the synthetic transport used for the repeated-signal cases. */
    f->relay = tunnelCreate(NULL, 0, 0);
    twfRequire(f->relay != NULL, "failed to create carrier relay");
#ifdef MUX_OUTPUT_CLIENT
    tunnelBind(f->prev, f->mux);
    tunnelBind(f->mux, f->relay);
    tunnelBind(f->relay, f->next);
    muxclientTestBind(f->mux);
    f->mux->fnInitU = frameChildInit;
#else
    tunnelBind(f->prev, f->relay);
    tunnelBind(f->relay, f->mux);
    tunnelBind(f->mux, f->next);
    muxserverTestBind(f->mux);
    f->mux->fnInitU = frameParentInit;
#endif
    f->chain    = twfChainCreate((tunnel_t *[]) {f->prev, f->mux, f->relay, f->next}, 4, false);
    f->parent_l = frameParent(f);
    f->child_l  = frameChild(f, f->parent_l, cid, false);
}

static void frameStop(mux_frame_fixture_t *f)
{
    const ww_lifecycle_context_t *shutdown = wwLifecycleProcessShutdown();
#ifdef MUX_OUTPUT_CLIENT
    muxclientTunnelOnWorkerQuiesce(f->mux, 0, shutdown);
#else
    muxserverTunnelOnWorkerQuiesce(f->mux, 0, shutdown);
#endif
    for (mux_frame_observer_t *item = f->observers; item; item = item->next)
        if (lineCanStartWork(item->line, item->endpoint))
            closeFrameEndpoint(item->endpoint, item->line);
#ifdef MUX_OUTPUT_CLIENT
    muxclientTunnelOnWorkerStop(f->mux, 0, shutdown);
#else
    muxserverTunnelOnWorkerStop(f->mux, 0, shutdown);
#endif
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
    tunnelDestroy(f->next);
}

static void fixtureTeardown(mux_frame_fixture_t *f)
{
    frameStop(f);
    memoryFree(f->capture);
    tunnelDestroy(f->mux);
    twfWorkerEnvTeardown(&f->env);
}
