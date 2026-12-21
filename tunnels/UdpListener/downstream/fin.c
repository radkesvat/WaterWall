#include "structure.h"

#include "loggers/network_logger.h"

void udplistenerTunnelDownstreamFinish(tunnel_t *t, line_t *l)
{
    udplistenerRequireCurrentLineWorker(l, "downstream Finish");
    udplistener_lstate_t *lstate = lineGetState(l, t);

    if (lstate->source_kind == kUdpListenerSourceStatic && lstate->idle_handle == NULL)
    {
        LOGF("UdpListener: downstream Finish reached a line absent from the idle inventory");
        abortProgramNow(1);
    }

    LOGD("UdpListener: finished downstream for FD:%x", lstate->listener_fd);
    udplistenerLinestateDestroy(t, l);
}
