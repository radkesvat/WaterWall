#pragma once

#include "flow_probe.h"
#include "protocol_est_ordering_fixture.h"

/* Each independent service can lose permission even when another service
 * remains writable. A blocked endpoint can close from Init immediately. */
static TunnelProgressFn est_backend_blocked, est_backend_ready;
static void             estCheckBackendHold(tunnel_t *owner, line_t *line)
{
    if (est_backend_blocked)
        est_backend_blocked(owner, line);
}
static void estCheckBackendRelease(tunnel_t *owner, line_t *line)
{
    if (est_backend_ready)
        est_backend_ready(owner, line);
}
static void estBackendInit(tunnel_t *owner, line_t *line)
{
    static twf_flow_probe_t probe[16];
    est_fixture_t          *fixture = estContext(owner);
    unsigned                index   = fixture->init_count;
    estInit(owner, line);
    if (! lineCanStartWork(line, owner) || ! tunnelCanSend(owner, line, false))
        return;
    twfRequire(index < ARRAY_SIZE(probe), "too many mock backends");
    twfProbeFlow(&probe[index], owner, line, false, NULL, estCheckBackendRelease);
    probe[index].blocked = estCheckBackendHold;
    if (tunnelConsumerPaused(owner, line, false))
        estCheckBackendHold(owner, line);
}

/* Each case owns one fixture and settles all its lines before the next.
 * A case may change its fault action while a service is active. */
static inline void estProbeBackends(est_fixture_t *fixture)
{
    est_backend_blocked    = estPause;
    est_backend_ready      = NULL;
    fixture->next->fnInitU = estBackendInit;
}
