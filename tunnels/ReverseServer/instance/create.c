#include "structure.h"

#include "loggers/network_logger.h"

tunnel_t *reverseserverTunnelCreate(node_t *node)
{

    int wc = getWorkersCount();

    tunnel_t *t = tunnelCreate(node,
                               sizeof(reverseserver_tstate_t) + (wc * sizeof(reverseserver_worker_state_t)),
                               sizeof(reverseserver_lstate_t));
    if (! t)
    {
        return NULL;
    }

    t->onPrepare     = reverseserverTunnelOnPrepair;
    t->fnInitU       = &reverseserverTunnelUpstreamInit;
    t->onLineCleanup = reverseserverCleanup;
    t->fnFinishU     = &reverseserverTunnelUpstreamFinish;
    t->fnPayloadU    = &reverseserverTunnelUpstreamPayload;
    t->fnPauseU      = &reverseserverTunnelUpstreamPause;
    t->fnResumeU     = &reverseserverTunnelUpstreamResume;

    t->fnEstD = &reverseserverTunnelDownstreamEst;

    t->onWorkerQuiesce = &reverseserverQuiesceDrains;
    t->onWorkerStop    = &reverseserverStopDrains;
    t->onDestroy       = &reverseserverTunnelDestroy;

    const cJSON *settings = node->node_settings_json;
    if (settings != NULL && ! cJSON_IsObject(settings))
    {
        LOGF("JSON Error: ReverseServer->settings (object field) : expected an object");
        tunnelDestroy(t);
        return NULL;
    }

    reverseserver_tstate_t *ts             = tunnelGetState(t);
    int64_t                 activation_min = kReverseActivationDefaultMinSize;
    int64_t                 activation_max = kReverseActivationDefaultMaxSize;
    if (jsonGetObjectIntegerInRange(settings,
                                    "activation-min-size",
                                    kReverseActivationHeaderSize,
                                    kReverseActivationMaxSize,
                                    &activation_min) == kJsonValueInvalid ||
        jsonGetObjectIntegerInRange(settings,
                                    "activation-max-size",
                                    kReverseActivationHeaderSize,
                                    kReverseActivationMaxSize,
                                    &activation_max) == kJsonValueInvalid ||
        activation_min > activation_max)
    {
        LOGF("ReverseServer: activation sizes must be integers in [4, 65536] with min <= max");
        tunnelDestroy(t);
        return NULL;
    }
    ts->activation_min_size = (uint32_t) activation_min;
    ts->activation_max_size = (uint32_t) activation_max;
    for (int i = 0; i < wc; ++i)
    {
        atomic_init(&ts->workers[i].users.count, 0);
        atomic_init(&ts->workers[i].reverse_links.count, 0);
        atomic_init(&ts->workers[i].incoming, 0);
    }
    if (! reverseclientHandshakeBuildFromSettings(
            settings, "ReverseServer", &ts->handshake_bytes, &ts->handshake_length))
    {
        tunnelDestroy(t);
        return NULL;
    }

    tunnel_t *pipe_tunnel = pipetunnelCreate(t);
    if (! pipe_tunnel)
    {
        // The wrapper never took ownership, so the child is still this call's.
        reverseclientHandshakeDestroy(ts->handshake_bytes);
        tunnelDestroy(t);
        return NULL;
    }

    return pipe_tunnel;
}
