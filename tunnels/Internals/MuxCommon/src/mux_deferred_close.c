#include "MuxCommon/mux_deferred_close.h"

#include "line.h"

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

static void muxDeferredClosesDrain(mux_deferred_closes_t *queue, wloop_t *loop, bool stopping)
{
    assert(! queue->running);
    queue->running   = true;
    queue->batch_end = queue->tail;
    while (queue->head != NULL &&
           (stopping || (queue->batch_end != NULL && ! queue->quiesced && wloopNormalDispatchAllowed(loop))))
    {
        line_t *line = muxDeferredCloseTake(queue, queue->head);
        if (lineIsAlive(line))
            queue->deliver(queue->tunnel, line, stopping);
        lineUnref(line);
    }
    queue->batch_end = NULL;
    queue->running   = false;
}

static void muxDeferredClosesOnWake(void *userdata)
{
    mux_deferred_closes_t *queue = userdata;
    muxDeferredClosesDrain(queue, getCurrentWorkerLoop(), false);
    muxDeferredClosesSchedule(queue, queue->tunnel, getCurrentWorkerWID(), queue->deliver);
}

void muxDeferredClosesSchedule(mux_deferred_closes_t *queue, tunnel_t *t, wid_t wid, MuxDeferredCloseFn deliver)
{
    assert(currentThreadOwnsWorker(wid));
    assert(queue->tunnel == NULL || (queue->tunnel == t && queue->deliver == deliver));
    queue->tunnel  = t;
    queue->deliver = deliver;
    if (queue->head == NULL || wloopDeferPending(&queue->wakeup) || queue->running || queue->quiesced)
        return;

    wloop_t *loop = getWorkerLoop(wid);
    assert(loop != NULL);
    discard wloopDefer(loop, &queue->wakeup, muxDeferredClosesOnWake, queue);
}

void muxDeferredClosesQuiesce(mux_deferred_closes_t *queue)
{
    queue->quiesced = true;
    if (wloopDeferPending(&queue->wakeup))
        discard wloopDeferCancel(getCurrentWorkerLoop(), &queue->wakeup);
}

void muxDeferredClosesStop(mux_deferred_closes_t *queue)
{
    muxDeferredClosesQuiesce(queue);
    muxDeferredClosesDrain(queue, NULL, true);
}
