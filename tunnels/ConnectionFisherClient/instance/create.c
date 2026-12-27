#include "structure.h"

#include "loggers/network_logger.h"

static bool connectionfisherclientLoadTries(connectionfisherclient_tstate_t *ts, const cJSON *settings)
{
    int simultaneous_tries = 2;

    getIntFromJsonObjectOrDefault(&simultaneous_tries, settings, "simultaneous-tries-perline", 2);

    if (simultaneous_tries < 1)
    {
        LOGF("JSON Error: ConnectionFisherClient->settings->simultaneous-tries-perline (int field) : expected a value "
             ">= 1");
        return false;
    }

    ts->simultaneous_tries_perline = (uint32_t) simultaneous_tries;
    return true;
}

tunnel_t *connectionfisherclientTunnelCreate(node_t *node)
{
    tunnel_t *t = tunnelCreate(node,
                               sizeof(connectionfisherclient_tstate_t) +
                                   getWorkersCount() * sizeof(connectionfisherclient_worker_t),
                               sizeof(connectionfisherclient_lstate_t));
    if (! t)
    {
        return NULL;
    }

    connectionfisherclient_tstate_t *ts = tunnelGetState(t);

    t->onLineCleanup   = connectionfisherclientCleanup;
    t->fnInitU         = &connectionfisherclientTunnelUpstreamInit;
    t->fnFinishU       = &connectionfisherclientTunnelUpstreamFinish;
    t->fnPayloadU      = &connectionfisherclientTunnelUpstreamPayload;
    t->fnPauseU        = &connectionfisherclientTunnelUpstreamPause;
    t->fnResumeU       = &connectionfisherclientTunnelUpstreamResume;
    t->fnEstD          = &connectionfisherclientTunnelDownstreamEst;
    t->fnFinishD       = &connectionfisherclientTunnelDownstreamFinish;
    t->fnPayloadD      = &connectionfisherclientTunnelDownstreamPayload;
    t->fnPauseD        = &connectionfisherclientTunnelDownstreamPause;
    t->fnResumeD       = &connectionfisherclientTunnelDownstreamResume;
    t->onWorkerQuiesce = &connectionfisherclientQuiesceDrains;
    t->onWorkerStop    = &connectionfisherclientStopDrains;

    if (! connectionfisherclientLoadTries(ts, node->node_settings_json))
    {
        t->onDestroy(t, wwLifecycleStartupRollback());
        return NULL;
    }

    return t;
}
