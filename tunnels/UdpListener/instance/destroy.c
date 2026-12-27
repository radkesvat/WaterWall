#include "structure.h"

#include "loggers/network_logger.h"

void udplistenerTunnelDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard               context;
    udplistener_tstate_t *state = tunnelGetState(t);

    if (state->worker_registries != NULL)
    {
        for (wid_t wid = 0; wid < state->workers_count; ++wid)
        {
            assert(udplistener_endpoint_map_t_size(&state->worker_registries[wid].endpoints) == 0);
            assert(state->worker_registries[wid].idle_table == NULL);
            udplistener_endpoint_map_t_drop(&state->worker_registries[wid].endpoints);
        }
        memoryFree(state->worker_registries);
        state->worker_registries = NULL;
    }

    vec_ipmask_t_drop(&state->white_list);
    vec_ipmask_t_drop(&state->black_list);

    memoryFree(state->interface_name);
    memoryFree(state->listen_address);

    tunnelDestroy(t);
}
