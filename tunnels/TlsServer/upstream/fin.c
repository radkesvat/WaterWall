#include "structure.h"

#include "loggers/network_logger.h"

void tlsserverTunnelUpStreamFinish(tunnel_t *t, line_t *l)
{
    tlsserver_lstate_t *ls = lineGetState(l, t);

    if (ls->verbose)
    {
        LOGD("TlsServer: worker %u received upstream Finish (upstream_finished=%d)",
             (unsigned int) lineGetWID(l),
             (int) ls->upstream_finished);
    }

    if (ls->fallback_mode)
    {
        tlsserverCloseFallbackFromUpstream(t, l, ls);
        return;
    }

    bool forward_upstream = ls->protected_init_sent && ! ls->upstream_finished;

    if (ls->verbose)
    {
        LOGD("TlsServer: destroying TLS state%s", forward_upstream ? " and forwarding upstream Finish" : "");
    }

    tlsserverLinestateDestroy(ls);

    if (forward_upstream)
    {
        tunnelNextUpStreamFinish(t, l);
    }
}
