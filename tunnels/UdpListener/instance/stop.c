#include "structure.h"

#include "loggers/network_logger.h"

void udplistenerTunnelOnQuiesceRequest(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard               context;
    udplistener_tstate_t *ts = tunnelGetState(t);
    atomicStoreExplicit(&ts->dynamic_admission_open, false, memory_order_release);
}

void udplistenerTunnelOnWorkerQuiesce(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    if (! currentThreadOwnsWorker(wid))
    {
        LOGF("UdpListener: worker quiesce arrived outside worker %u", (unsigned int) wid);
        abortProgramNow(1);
    }

    udplistener_tstate_t *ts = tunnelGetState(t);

    if (wid < ts->workers_count)
    {
        udplistener_worker_registry_t *reg = &ts->worker_registries[wid];
        if (reg->idle_table != NULL)
            localidletableQuiesce(reg->idle_table);
        c_foreach(it, udplistener_endpoint_map_t, reg->endpoints)
        {
            udplistener_dynamic_endpoint_t *ep = it.ref->second;
            // Stop owns retirement once worker quiescence has taken over.
            if (ep->line)
                tunnelCancelNotify(t, ep->line, false, kNotifyTurn);
            udplistenerQuiesceDynamicEndpoint(ep);
        }
    }
}

void udplistenerTunnelOnWorkerStop(tunnel_t *t, wid_t wid, const ww_lifecycle_context_t *context)
{
    discard context;
    if (! currentThreadOwnsWorker(wid))
    {
        LOGF("UdpListener: worker stop arrived outside worker %u", (unsigned int) wid);
        abortProgramNow(1);
    }

    udplistener_tstate_t *ts = tunnelGetState(t);

    if (wid < ts->workers_count)
    {
        udplistener_worker_registry_t *reg = &ts->worker_registries[wid];
        while (udplistener_endpoint_map_t_size(&reg->endpoints) > 0)
        {
            udplistener_endpoint_map_t_iter it = udplistener_endpoint_map_t_begin(&reg->endpoints);
            udplistenerRetireDynamicEndpoint(it.ref->second);
        }
        if (reg->idle_table != NULL)
        {
            localidletableDestroy(reg->idle_table);
            reg->idle_table = NULL;
        }
    }
}
