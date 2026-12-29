#include "structure.h"

#include "loggers/network_logger.h"

void ctpTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard       context;
    nodeApiUnregister(t);
    ctp_tstate_t *ts = tunnelGetState(t);

    // Idempotent: Stop already ran this on the normal shutdown path.
    ctpDestroyLwipResources(t);

    domainresolverDestroyChild(&ts->domain_resolver);
    dnsPolicyDestroy(&ts->dns_policy);
    addresscontextReset(&ts->target_addr);

    ctpFlowRegistryDestroy(ts);

    if (ts->terminal_lines != NULL)
    {
        for (wid_t wid = 0; wid < ts->netifs_count; ++wid)
        {
            assert(ts->terminal_lines[wid] == NULL);
        }
        memoryFree(ts->terminal_lines);
        ts->terminal_lines = NULL;
    }

    memoryFree(ts->active_lines);
    ts->active_lines = NULL;

    if (ts->netifs != NULL)
    {
        memoryFree(ts->netifs);
        ts->netifs       = NULL;
        ts->netifs_count = 0;
    }

    ctpHandoffBudgetDetach(ts->handoff_budget);
    ts->handoff_budget            = NULL;
    const uint64_t fragment_drops = atomicLoadU64Relaxed(&ts->fragment_drops);
    if (fragment_drops != 0)
        LOGI("ConnectionToPackets: unsupported IPv4 fragments dropped=%llu", (unsigned long long) fragment_drops);
    tunnelDestroy(t);
}
