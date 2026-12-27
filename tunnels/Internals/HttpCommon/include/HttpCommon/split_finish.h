#pragma once

#include "line.h"
#include "tunnel.h"

/* The terminal wire's HTTP slot retires before its last handoff can reach
 * the transport. Keep only the companion allocation until WW reports the
 * transport's Finish. The companion may have closed independently. */
typedef struct http_split_finish_s
{
    tunnel_t *owner;
    line_t   *companion;
    void (*release)(tunnel_t *, line_t *);
} http_split_finish_t;

static inline void httpSplitSettled(void *userdata, bool delivered)
{
    http_split_finish_t *wait = userdata;
    if (lineCanStartWork(wait->companion, wait->owner))
    {
        if (delivered)
            wait->release(wait->owner, wait->companion);
        else
            tunnelFailLine(wait->owner, wait->companion);
    }
    lineUnref(wait->companion);
    memoryFree(wait);
}

static inline bool httpSplitStartFinish(tunnel_t *owner, line_t *wire, bool upstream, line_t *companion,
                                        void (*release)(tunnel_t *, line_t *))
{
    if (companion != NULL && lineCanStartWork(companion, owner))
    {
        http_split_finish_t *wait = memoryAllocate(sizeof(*wait));
        *wait                     = (http_split_finish_t) {.owner = owner, .companion = companion, .release = release};
        lineRef(companion);
        if (! tunnelFinishDelivery(owner, wire, upstream, httpSplitSettled, wait))
        {
            httpSplitSettled(wait, false);
            return false;
        }
    }

    /* No HTTP peer remains on the source side. Start this wire's own
     * deadline now, even when its first unsent byte has no runnable wake. */
    tunnelCloseSide(owner, wire, ! upstream);
    return tunnelFinishIsDeferred(owner, wire);
}
