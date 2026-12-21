#include "context.h"

/*
 * Dispatches context events to upstream or downstream tunnel callbacks.
 */

void contextApplyOnTunnelU(context_t *c, tunnel_t *t)
{
    if (c->payload)
    {
        tunnelUpstreamPayload(t, c->line, c->payload);
        c->payload = NULL; // Clear payload after applying
        return;
    }
    if (c->init)
    {
        tunnelUpstreamInit(t, c->line);
        return;
    }

    if (c->finish)
    {
        tunnelUpstreamFinish(t, c->line);
        return;
    }

    if (c->est)
    {
        tunnelUpstreamEst(t, c->line);
        return;
    }

    if (c->pause)
    {
        tunnelUpstreamPause(t, c->line);
        return;
    }

    if (c->resume)
    {
        tunnelUpstreamResume(t, c->line);
        return;
    }
    assert(false);
}

void contextApplyOnTunnelD(context_t *c, tunnel_t *t)
{
    if (c->payload)
    {
        tunnelDownstreamPayload(t, c->line, c->payload);
        c->payload = NULL; // Clear payload after applying
        return;
    }
    if (c->init)
    {
        tunnelDownstreamInit(t, c->line);
        return;
    }

    if (c->finish)
    {
        tunnelDownstreamFinish(t, c->line);
        return;
    }

    if (c->est)
    {
        tunnelDownstreamEst(t, c->line);
        return;
    }

    if (c->pause)
    {
        tunnelDownstreamPause(t, c->line);
        return;
    }

    if (c->resume)
    {
        tunnelDownstreamResume(t, c->line);
        return;
    }
    assert(false);

}
