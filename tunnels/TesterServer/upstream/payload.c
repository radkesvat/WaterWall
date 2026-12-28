#include "structure.h"

#include "loggers/network_logger.h"

input_result_t testerserverTunnelUpstreamPayload(tunnel_t *t, line_t *l, input_t *input)
{
    sbuf_t                *buf = inputTake(input);
    testerserver_tstate_t *ts = tunnelGetState(t);
    if (ts->upstream_affinity != NULL)
    {
        packetAffinityForward(ts->upstream_affinity, l, buf);
        return kInputReady;
    }
    testerserverTunnelUpstreamPayloadAfterAffinity(t, l, buf);
    return kInputReady;
}

void testerserverTunnelUpstreamPayloadAfterAffinity(tunnel_t *t, line_t *l, sbuf_t *buf)
{
    testerserver_lstate_t *ls = lineGetState(l, t);
    testerserver_tstate_t *ts = tunnelGetState(t);

    if (UNLIKELY(ls->terminal_failure))
    {
        lineReuseBuffer(l, buf);
        return;
    }

    if (ts->packet_mode)
    {
        ls->response_to_next = false;
        if (ts->packet_stateless)
        {
            testerserverHandlePacketStatelessRequestPayload(t, l, buf);
            return;
        }

        testerserverHandlePacketRequestPayload(t, l, buf);
        return;
    }

    if (ls->response_ready)
    {
        lineReuseBuffer(l, buf);
        testerserverFail(t, l, "received extra request payload after request verification completed");
        return;
    }

    if (sbufGetLength(buf) > testerserverGetRemainingBytes(t, ls->request_rx_index) - ls->request_rx_offset)
    {
        lineReuseBuffer(l, buf);
        testerserverFail(t, l, "request exceeds remaining expected bytes");
        return;
    }
    const uint8_t before = ls->request_rx_index;
    if (! testerserverVerifyStreamInput(t, l, buf))
    {
        lineReuseBuffer(l, buf);
        testerserverFail(t, l, "request chunk did not match the expected pattern");
        return;
    }
    lineReuseBuffer(l, buf);

    if (ls->request_rx_index == testerserverGetChunkCount(t))
    {
        ls->response_ready = true;
        testerserverScheduleResponseSend(t, l, ls);
        return;
    }

    if (ls->request_rx_index != before && ts->streaming_response)
    {
        testerserverScheduleResponseSend(t, l, ls);
    }
}
