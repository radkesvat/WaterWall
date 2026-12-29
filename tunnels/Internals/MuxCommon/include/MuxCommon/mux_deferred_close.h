#pragma once

#include "tunnel.h"

typedef void (*MuxDeferredCloseFn)(tunnel_t *t, line_t *line);

typedef struct mux_deferred_close_s
{
    struct mux_deferred_close_s *prev;
    struct mux_deferred_close_s *next;
    line_t                      *line;
} mux_deferred_close_t;

/* One FIFO per mux and owner worker. A queued child can still be open: its
 * DATA or flow callbacks must also wait for the originating close to return.
 * The FIFO retains the line until dispatch or removal by its Finish path. */
typedef struct mux_deferred_closes_s
{
    mux_deferred_close_t *head;
    mux_deferred_close_t *tail;
    mux_deferred_close_t *batch_end;
    wloop_deferred_t      wakeup;
    tunnel_t             *tunnel;
    MuxDeferredCloseFn    deliver;
    bool                  running;
} mux_deferred_closes_t;

void muxDeferredCloseAdd(mux_deferred_closes_t *queue, mux_deferred_close_t *item, line_t *line);
void muxDeferredCloseRemove(mux_deferred_closes_t *queue, mux_deferred_close_t *item);

/* A single detached child can start its drain inside parent cleanup.
 * Consume the reference taken before releasing the parent. */
void muxCloseSingleChild(tunnel_t *t, line_t *line, MuxDeferredCloseFn deliver);

/* Schedule only after publishing the pending child state. A closed loop leaves
 * the FIFO intact for worker Stop. Delivery unlinks the item first, so a peer
 * Finish before dispatch can consume the pending work by removing the item. */
void muxDeferredClosesSchedule(mux_deferred_closes_t *queue, tunnel_t *t, wid_t wid, MuxDeferredCloseFn deliver);
void muxDeferredClosesQuiesce(mux_deferred_closes_t *queue);
void muxDeferredClosesStop(mux_deferred_closes_t *queue);
