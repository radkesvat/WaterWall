#include "structure.h"

#include "loggers/network_logger.h"
#include "tricks/echsnitrick/trick.h"
#include "tricks/firstsni/trick.h"
#include "tricks/overlapsni/trick.h"
#include "tricks/smugglefin/trick.h"
#include "tricks/smugglesni/trick.h"
#include "tricks/synfinsni/trick.h"

static void destroyInternalTlsClient(ipmanipulator_tstate_t *state)
{
    if (state->internal_tls_client_tunnel != NULL)
    {
        tunnelOwnedChildDestroy(state->internal_tls_client_tunnel);
        state->internal_tls_client_tunnel = NULL;
    }
    if (state->internal_tls_client_settings != NULL)
    {
        cJSON_Delete(state->internal_tls_client_settings);
        state->internal_tls_client_settings = NULL;
    }

    nodeClearChild(&state->internal_tls_client_node);

    state->trick_real_sni_tls_client_tunnel    = NULL;
    state->trick_overlap_sni_tls_client_tunnel = NULL;
    state->trick_synfin_sni_tls_client_tunnel  = NULL;
}

void ipmanipulatorDestroy(tunnel_t *t, const ww_lifecycle_context_t *context)
{
    discard                 context;
    ipmanipulator_tstate_t *state = tunnelGetState(t);

    if (state->upstream_affinity != NULL)
    {
        packetAffinityDestroy(state->upstream_affinity);
    }
    if (state->downstream_affinity != NULL)
    {
        packetAffinityDestroy(state->downstream_affinity);
    }

    destroyInternalTlsClient(state);
    firstsnitrickDestroyState(t);
    ipmanipulatorDestroyTlsCaptureState(t);
    overlapsnitrickDestroyState(t);
    echsnitrickDestroyState(t);
    smugglefintrickDestroyState(t);
    smugglesnitrickDestroyState(t);
    synfinsnitrickDestroyState(t);

    if (state->trick_first_sni_value != NULL)
    {
        memoryFree(state->trick_first_sni_value);
    }

    if (state->trick_smuggle_sni_value != NULL)
    {
        memoryFree(state->trick_smuggle_sni_value);
    }

    if (state->trick_overlap_sni_value != NULL)
    {
        memoryFree(state->trick_overlap_sni_value);
    }

    if (state->trick_synfin_sni_value != NULL)
    {
        memoryFree(state->trick_synfin_sni_value);
    }

    if (state->trick_ech_sni_value != NULL)
    {
        memoryFree(state->trick_ech_sni_value);
    }

    tunnelDestroy(t);
}
