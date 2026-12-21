#include "structure.h"

void halfduplexserverTunnelUpstreamResume(tunnel_t *t, line_t *l)
{
    halfduplexserver_lstate_t *ls = lineGetState(l, t);
    // A transport can report pressure before the intro identifies its role.
    ls->transport_paused = false;
    if (ls->state == kCsDownloadDirect)
        tunnelNextUpstreamResume(halfduplexserverOwner(t), ls->main_line);
}
