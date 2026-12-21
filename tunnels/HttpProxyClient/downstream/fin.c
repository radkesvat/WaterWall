#include "internal.h"
#include "loggers/network_logger.h"
void httpproxyclientTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    hpc_lstate_t *ls = lineGetState(l, t);
    hpc_tstate_t *ts = tunnelGetState(t);
    if (ts->verbose &&
        (! ls->accepted || (! ts->connect && ls->body.kind != kHpsBodyEof && ls->body.kind != kHpsBodyDone)))
        LOGD("HttpProxyClient: response truncated");
    hpcDestroyState(t, l);
    tunnelPrevDownstreamFinish(t, l);
}
