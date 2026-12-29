#pragma once

#include "line.h"
#include "tunnel.h"
#include "tunnel_dispatch.h"
#include "tunnel_flow_advanced.h"
#include "tunnel_progress.h"

/* A mock producer may inject a fault when its observed permission changes.
 * Recheck the level after dispatch, as a second hold can replace a release.
 * Storage belongs to the test and must survive until slot teardown. */
typedef struct twf_flow_probe_s
{
    struct twf_flow_probe_s *next;
    tunnel_t                *owner;
    line_t                  *line;
    bool                     upstream;
    TunnelProgressFn         blocked;
    TunnelProgressFn         ready;
} twf_flow_probe_t;

/* Several mock lines can share one endpoint. Each probe has static
 * fixture lifetime. The newest binding wins when a pool reuses a line. */
static twf_flow_probe_t *twf_flow_probes;

static inline void twfProbeFlowChanged(tunnel_t *owner, line_t *line)
{
    twf_flow_probe_t *probe = twf_flow_probes;
    while (probe && (probe->owner != owner || probe->line != line))
        probe = probe->next;
    if (! probe)
        abort();
    bool upstream = probe->upstream;
    if (! tunnelCanSend(owner, line, upstream))
        return;
    if (! tunnelNotifyPressure(owner, line, upstream, false))
        abort();
    TunnelProgressFn action = tunnelConsumerPaused(owner, line, upstream) ? probe->blocked : probe->ready;
    if (action)
        action(owner, line);
}

static inline void twfProbeFlow(twf_flow_probe_t *probe, tunnel_t *owner, line_t *line, bool upstream,
                                TunnelProgressFn blocked, TunnelProgressFn ready)
{
    twf_flow_probe_t **pos = &twf_flow_probes;
    while (*pos && *pos != probe)
        pos = &(*pos)->next;
    if (*pos)
        *pos = probe->next;
    tunnelCancelNotify(owner, line, upstream, kNotifyTurn | kNotifyPressure);
    if (! lineCanStartWork(line, owner) || ! tunnelCanSend(owner, line, upstream))
        return;
    probe->owner              = owner;
    probe->line               = line;
    probe->upstream           = upstream;
    probe->blocked            = blocked;
    probe->ready              = ready;
    probe->next               = twf_flow_probes;
    twf_flow_probes           = probe;
    owner->onProtocolProgress = twfProbeFlowChanged;
    if (! (tunnelConsumerPaused(owner, line, upstream) && blocked ? tunnelRequestTurn(owner, line, upstream, false)
                                                                  : tunnelNotifyPressure(owner, line, upstream, false)))
        abort();
}
