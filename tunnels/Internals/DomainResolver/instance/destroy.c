#include "structure.h"

void domainresolverDestroyChild(node_t *child)
{
    nodeDestroyChildWithOwnedSettings(child);
}

void domainresolverTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                  context;
    domainresolver_tstate_t *ts = tunnelGetState(t);
    for (unsigned wid = 0; wid < ts->dns_workers_count; ++wid)
        assert(ts->dns_workers[wid] == NULL);
    nodeDestroyChildWithOwnedSettings(&ts->dns_connector_node);
    nodeDestroyChild(&ts->dns_head_node);
    memoryFree(ts->dns_servers);
    memoryFree(ts->dns_next);
    memoryFree(ts->dns_workers);
    memoryFree(ts->dns_worker_closed);
    memoryFree(ts->pending_logs);
    tunnelDestroy(t);
}
