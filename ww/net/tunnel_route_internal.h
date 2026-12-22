#pragma once

/* Private to normal-line dispatch. Fix the selected path at Init submission,
 * then follow the same edges through retirement and forced cleanup. */
#include "line.h"
#include "loggers/internal_logger.h"

/* Only a branch or merge needs extra route storage. Keep its first
 * exceptional edge with the tail so a single choice needs one allocation. */
typedef struct tunnel_edge_s
{
    tunnel_t             *from, *to;
    struct tunnel_edge_s *next;
} tunnel_edge_t;

typedef struct tunnel_route_s
{
    tunnel_t     *tail;
    tunnel_edge_t first;
} tunnel_route_t;

static inline tunnel_t *lineNeighbor(const line_t *line, tunnel_t *self, bool upstream)
{
    if (! upstream && self == line->creator)
        return NULL;
    const tunnel_route_t *route = line->selected_route;
    if (route != NULL)
    {
        /* The configured next at the end of a chosen path may lead
         * back into it. Only a successful Init extends that path. */
        if (upstream && self == route->tail)
            return NULL;
        for (const tunnel_edge_t *edge = &route->first; edge != NULL; edge = edge->next)
        {
            if (upstream ? edge->from == self : edge->to == self)
                return upstream ? edge->to : edge->from;
        }
    }
    /* A nonreciprocal hop exists only after selection. */
    if (upstream && (self->next == line->creator || (self->next != NULL && self->next->prev != self)))
        return NULL;
    return upstream ? self->next : self->prev;
}

static inline bool freshSlot(const line_t *line, const tunnel_t *t)
{
    return tunnelIsEnabledForLine(t, line) && ! lineTunnelIsAttached(line, t);
}

/* Selection fixes the route before the call can queue or enter a callback.
 * Only actual delivery attaches the destination. A pending Init already
 * reserves the single open end, even if it is the default branch. */
static inline bool selectEdge(line_t *line, tunnel_t *from, tunnel_t *to)
{
    if (from == NULL || to == NULL || line->pending_init != NULL)
        return false;

    /* Slot numbers are only meaningful inside one finalized chain. This
     * includes resolved Init on an otherwise ordinary reciprocal pair. */
    tunnel_chain_t *chain = line->creator->chain;
    if (UNLIKELY(chain == NULL || ! chain->finalized || from->chain != chain || to->chain != chain ||
                 line->pools != chain->line_pools))
    {
        LOGF("Normal Init does not belong to this line's finalized chain");
        abortProgramNow(1);
    }
    if (! lineTunnelIsAttached(line, from) || ! freshSlot(line, to))
        return false;

    const bool      ordinary = from->next == to && to->prev == from;
    tunnel_route_t *route    = line->selected_route;
    if (route == NULL)
    {
        if (ordinary)
            return true; // The default successor is the fresh target checked above.
        tunnel_t *next = lineNeighbor(line, from, true);
        if (next != NULL && ! freshSlot(line, next))
            return false;

        route                = memoryAllocate(sizeof(*route));
        *route               = (tunnel_route_t) {.tail = to, .first = {.from = from, .to = to}};
        line->selected_route = route;
        return true;
    }

    if (route->tail != from)
        return false;
    route->tail = to;
    if (! ordinary)
    {
        tunnel_edge_t *edge = memoryAllocate(sizeof(*edge));
        *edge               = (tunnel_edge_t) {.from = from, .to = to, .next = route->first.next};
        route->first.next   = edge;
    }
    return true;
}

static inline void releaseRoute(line_t *line)
{
    tunnel_edge_t *edge = line->selected_route->first.next;
    while (edge != NULL)
    {
        tunnel_edge_t *next = edge->next;
        memoryFree(edge);
        edge = next;
    }
    memoryFree(line->selected_route);
    line->selected_route = NULL;
}
