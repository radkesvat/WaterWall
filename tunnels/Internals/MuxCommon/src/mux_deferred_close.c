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
    if (queue->head == NULL && queue->timer != NULL)
    {
        wtimerDelete(queue->timer);
        queue->timer = NULL;
    }
}

static void muxDeferredClosesDrain(mux_deferred_closes_t *queue, wloop_t *loop, bool stopping)
{
    assert(! queue->running);
    queue->running = true;
    while (queue->head != NULL && (stopping || (! queue->quiesced && wloopNormalDispatchAllowed(loop))))
    {
        line_t *line = muxDeferredCloseTake(queue, queue->head);
        if (lineIsAlive(line))
            queue->deliver(queue->tunnel, line, stopping);
        lineUnref(line);
    }
    queue->running = false;
}

static void muxDeferredClosesOnTimer(wtimer_t *timer)
{
    mux_deferred_closes_t *queue = weventGetUserdata(timer);
    assert(queue->timer == timer);
    queue->timer = NULL;
    muxDeferredClosesDrain(queue, weventGetLoop(timer), false);
}

void muxDeferredClosesSchedule(mux_deferred_closes_t *queue, tunnel_t *t, wid_t wid, MuxDeferredCloseFn deliver)
{
    assert(currentThreadOwnsWorker(wid));
    assert(queue->tunnel == NULL || (queue->tunnel == t && queue->deliver == deliver));
    queue->tunnel  = t;
    queue->deliver = deliver;
    if (queue->head == NULL || queue->timer != NULL || queue->running || queue->quiesced)
        return;

    wloop_t *loop = getWorkerLoop(wid);
    assert(loop != NULL);
    queue->timer = wtimerAddDeadline(loop, muxDeferredClosesOnTimer, 1);
    if (queue->timer != NULL)
        weventSetUserData(queue->timer, queue);
}

void muxDeferredClosesQuiesce(mux_deferred_closes_t *queue)
{
    queue->quiesced = true;
    if (queue->timer != NULL)
    {
        wtimerDelete(queue->timer);
        queue->timer = NULL;
    }
}

void muxDeferredClosesStop(mux_deferred_closes_t *queue)
{
    muxDeferredClosesQuiesce(queue);
    muxDeferredClosesDrain(queue, NULL, true);
}
