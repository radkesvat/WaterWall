#include "structure.h"

void halfduplexserverTunnelUpStreamPause(tunnel_t *t, line_t *l)
{
    halfduplexserver_lstate_t *ls = lineGetState(l, t);
    // A transport can report pressure before the intro identifies its role.
    ls->transport_paused = true;
    if (ls->state == kCsDownloadDirect)
        tunnelNextUpStreamPause(halfduplexserverOwner(t), ls->main_line);
}
