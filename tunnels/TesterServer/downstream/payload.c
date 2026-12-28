#include "structure.h"

#include "loggers/network_logger.h"

input_result_t testerserverTunnelDownstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                *buf = inputTake(input);
    testerserver_tstate_t *ts = tunnelGetState(t);
    if (ts->downstream_affinity != NULL)
    {
        packetAffinityForward(ts->downstream_affinity, l, buf);
        return kInputReady;
    }
    testerserverTunnelDownstreamPayloadAfterAffinity(t, l, buf);
    return kInputReady;
}

void testerserverTunnelDownstreamPayloadAfterAffinity(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    testerserver_tstate_t *ts = tunnelGetState(t);
    testerserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->terminal_failure))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (! ts->packet_mode)
    {
        discard buf;
        LOGF("TesterServer: downstreamPayload disabled");
        abortProgramNow(1);
    }

    ls->response_to_next = true;
    testerserverHandlePacketRequestPayload(t, l, buf);
}
