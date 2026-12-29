#include "MuxCommon/mux_deferred_close.h"

#include "line.h"
#include "tunnel_dispatch.h"
#include "tunnel_progress.h"

void muxDeferredCloseAdd(mux_deferred_closes_t *queue, mux_deferred_close_t *item, line_t *line)
{
    assert(lineIsOnCurrentWorker(line) && lineIsAlive(line));
    if (item->line != NULL)
    {
        assert(item->line == line);
        return;
    }

    lineRef(line);
    item->line = line;
    item->prev = queue->tail;
    if (queue->tail != NULL)
        queue->tail->next = item;
    else
        queue->head = item;
    queue->tail = item;
}

static line_t *muxDeferredCloseTake(mux_deferred_closes_t *queue, mux_deferred_close_t *item)
{
    line_t *line = item->line;
    assert(line != NULL && lineIsOnCurrentWorker(line));
    if (queue->batch_end == item)
        queue->batch_end = item->prev;
    if (item->prev != NULL)
        item->prev->next = item->next;
    else
        queue->head = item->next;
    if (item->next != NULL)
        item->next->prev = item->prev;
    else
        queue->tail = item->prev;
    *item = (mux_deferred_close_t) {0};
    return line;
}

void muxDeferredCloseRemove(mux_deferred_closes_t *queue, mux_deferred_close_t *item)
{
    if (item->line == NULL)
        return;

    lineUnref(muxDeferredCloseTake(queue, item));
    if (queue->head == NULL && wloopDeferPending(&queue->wakeup))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &queue->wakeup);
}

void muxCloseSingleChild(tunnel_t *t, line_t *line, MuxDeferredCloseFn deliver)
{
    if (wloopIsQuiescing(getCurrentWorkerLoop()))
        tunnelFailLine(t, line);
    else if (tunnelDispatchAdmitCallback(line, t))
        deliver(t, line);
    lineUnref(line);
}

typedef struct
{
    mux_deferred_closes_t *queue;
    line_t                *line;
} mux_child_turn_t;

static void deliverChild(void *userdata)
{
    mux_child_turn_t *turn = userdata;
    turn->queue->deliver(turn->queue->tunnel, turn->line);
}

static void muxDeferredClosesOnWake(void *userdata)
{
    mux_deferred_closes_t *queue = userdata;
    assert(! queue->running);
    queue->running   = true;
    queue->batch_end = queue->tail;
    while (queue->batch_end)
    {
        mux_deferred_close_t *item = queue->head;
        line_t               *line = muxDeferredCloseTake(queue, item);
        if (tunnelDispatchHasRunnableEntries(line))
        {
            /* The dispatch wake can itself have yielded with older Init,
             * pressure or a competing Finish still in its FIFO. */
            if (tunnelDispatchAdmitCallback(line, queue->tunnel))
                muxDeferredCloseAdd(queue, item, line);
        }
        else
        {
            mux_child_turn_t turn = {.queue = queue, .line = line};
            discard          tunnelRunRoot(queue->tunnel, line, deliverChild, &turn);
        }
        lineUnref(line);
    }
    queue->running = false;
    muxDeferredClosesSchedule(queue, queue->tunnel, getCurrentWorkerWID(), queue->deliver);
}

void muxDeferredClosesSchedule(mux_deferred_closes_t *queue, tunnel_t *t, wid_t wid, MuxDeferredCloseFn deliver)
{
    assert(currentThreadOwnsWorker(wid));
    assert(queue->tunnel == NULL || (queue->tunnel == t && queue->deliver == deliver));
    queue->tunnel  = t;
    queue->deliver = deliver;
    if (queue->head == NULL || wloopDeferPending(&queue->wakeup) || queue->running)
        return;

    discard wloopDefer(getWorkerLoop(wid), &queue->wakeup, muxDeferredClosesOnWake, queue);
}

void muxDeferredClosesQuiesce(mux_deferred_closes_t *queue)
{
    discard wloopDeferCancel(getCurrentWorkerLoop(), &queue->wakeup);
}

void muxDeferredClosesStop(mux_deferred_closes_t *queue)
{
    assert(! queue->running && ! wloopDeferPending(&queue->wakeup));
    while (queue->head)
    {
        line_t *line = muxDeferredCloseTake(queue, queue->head);
        tunnelFailLine(queue->tunnel, line);
        lineUnref(line);
    }
}
