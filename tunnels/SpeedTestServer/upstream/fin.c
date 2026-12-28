#include "structure.h"

#include "loggers/network_logger.h"

void speedtestserverTunnelUpstreamFinish(tunnel_t *t, line_t *l)
{
    speedtestserver_lstate_t *ls = lineGetState(l, t);

    if (ls->receive.payload_len != 0 || tunnelInputBytes(t, l, true) != 0)
    {
        LOGW("SpeedTestServer: truncated TCP frame on stream %u", (unsigned) ls->stream_id);
        tunnelFailLine(t, l);
        return;
    }
    if (! ls->closing && ls->hello_received && ls->upload && ! ls->receiver_finished && speedtestserverLogsEnabled(t))
    {
        LOGW("SpeedTestServer: stream %u closed before upload END", (unsigned int) ls->stream_id);
    }
}
