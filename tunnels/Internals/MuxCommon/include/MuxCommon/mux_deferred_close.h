#pragma once

#include "wwapi.h"

typedef struct mux_deferred_close_s
{
    struct mux_deferred_close_s *prev;
    struct mux_deferred_close_s *next;
    line_t                      *line;
} mux_deferred_close_t;

/* Only detached Credit children enter this worker FIFO. Each entry holds
 * one reference until the worker takes it or child cleanup cancels it. */
typedef struct mux_deferred_closes_s
{
    mux_deferred_close_t *head;
    mux_deferred_close_t *tail;
    mux_deferred_close_t *batch_end;
    wloop_deferred_t      wakeup;
    tunnel_t             *tunnel;
    bool                  running;
} mux_deferred_closes_t;

/* Add an unqueued child. Delivery takes the entry before any requeue. */
void muxDeferredCloseAdd(mux_deferred_closes_t *queue, mux_deferred_close_t *item, line_t *line);
void muxDeferredCloseRemove(mux_deferred_closes_t *queue, mux_deferred_close_t *item);

/* Run one admitted Credit child turn. */
void muxDeliverDetachedChild(tunnel_t *t, line_t *line);

/* A single detached child can start its drain inside parent cleanup.
 * Consume the reference taken before releasing the parent. */
void muxCloseSingleChild(tunnel_t *t, line_t *line);

/* Schedule only after publishing the pending child state. A closed loop leaves
 * the FIFO intact for worker Stop. Delivery unlinks the item first, so a peer
 * Finish before dispatch can consume the pending work by removing the item. */
void muxDeferredClosesSchedule(mux_deferred_closes_t *queue, tunnel_t *t, wid_t wid);
void muxDeferredClosesQuiesce(mux_deferred_closes_t *queue);
void muxDeferredClosesStop(mux_deferred_closes_t *queue);
