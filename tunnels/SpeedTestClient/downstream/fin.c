#include "structure.h"

#include "loggers/network_logger.h"

void speedtestclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    speedtestclient_lstate_t *ls = lineGetState(l, t);

    if (ls->receive.payload_len != 0 || tunnelInputBytes(t, l, false) != 0)
    {
        LOGW("SpeedTestClient: truncated TCP frame on stream %u", (unsigned) ls->stream_id);
        tunnelFailLine(t, l);
        return;
    }
    if (ls->received_reports >= ls->expected_reports && ls->sender_finished && ls->receiver_finished)
    {
        ls->success = true;
        return;
    }

    LOGE("SpeedTestClient: stream %u failed: transport closed before the speed test completed",
         (unsigned) ls->stream_id);
}
