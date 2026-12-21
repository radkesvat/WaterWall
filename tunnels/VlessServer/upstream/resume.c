#include "internal.h"

void vlessserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    vlessserver_lstate_t *ls = lineGetState(l, t);

    if (UNLIKELY(ls->phase == kVlessServerPhaseClosing))
    {
        return;
    }

    assert(ls->line_kind != kVlessServerLineKindUdpRemote);

    ls->response_paused        = false;
    ls->pending_receiver_pause = false;

    if (UNLIKELY(ls->phase == kVlessServerPhaseFallback))
    {
        tunnel_t *fallback = ((vlessserver_tstate_t *) tunnelGetState(t))->fallback_tunnel;
        assert(fallback != NULL);
        tunnelUpstreamResume(fallback, l);
        return;
    }

    if (ls->phase == kVlessServerPhaseTcp)
    {
        tunnelNextUpstreamResume(t, l);
        return;
    }

    if (ls->phase == kVlessServerPhaseUdp)
    {
        line_t *remote_l = ls->udp_remote_line;
        if (remote_l != NULL)
        {
            tunnelNextUpstreamResume(t, remote_l);
        }
    }
}
