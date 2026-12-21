#include "structure.h"

void connectionfisherclientTunnelUpstreamPause(tunnel_t *t, line_t *line)
{
    connectionfisherclient_lstate_t *ls = lineGetState(line, t);
    assert(ls->role == kConnectionFisherClientRoleMain);
    ls->pause_from_prev = true;
    if (ls->selected_child != NULL)
        tunnelNextUpstreamPause(t, ls->selected_child);
}
