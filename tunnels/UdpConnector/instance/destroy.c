#include "structure.h"

#include "loggers/network_logger.h"

static void udpconnectorDestroyInternalDomainResolverChain(udpconnector_tstate_t *ts)
{
    if (ts->domain_resolver_tunnel != NULL)
    {
        tunnelOwnedChildDestroy(ts->domain_resolver_tunnel);
        ts->domain_resolver_tunnel = NULL;
    }

    if (ts->domain_resolver_settings != NULL)
    {
        cJSON_Delete(ts->domain_resolver_settings);
        ts->domain_resolver_settings = NULL;
    }

    nodeClearChild(&ts->domain_resolver_node);
}

void udpconnectorTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                context;
    udpconnector_tstate_t *ts = tunnelGetState(t);

    if (ts->workers != NULL)
    {
        for (wid_t wid = 0; wid < getWorkersCount(); ++wid)
        {
            const udpconnector_worker_t *worker = &ts->workers[wid];
            if (UNLIKELY(worker->idle_table != NULL || worker->head != NULL))
            {
                LOGF("UdpConnector: destroy reached undrained worker resources for worker %u", (unsigned int) wid);
                abortProgramNow(1);
            }
        }
        memoryFree(ts->workers);
        ts->workers = NULL;
    }

    udpconnectorDestroyInternalDomainResolverChain(ts);

    for (uint32_t i = 0; i < ts->destinations_count; ++i)
    {
        dynamicvalueDestroy(ts->destinations[i].dest_addr_selected);
        dynamicvalueDestroy(ts->destinations[i].dest_port_selected);
    }
    memoryFree(ts->destinations);
    memoryFree(ts->interface_name);
    memoryFree(ts->source_ip);

    dnsPolicyDestroy(&ts->dns_policy);
    tunnelDestroy(t);
}
